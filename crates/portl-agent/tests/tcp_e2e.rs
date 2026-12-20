#[allow(dead_code)]
mod common;
#[path = "common/delta.rs"]
mod delta;

use std::io::ErrorKind;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use portl_agent::{AgentConfig, DiscoveryConfig, run_task};
use portl_core::id::Identity;
use portl_core::net::{accept_tcp_reverse_once, open_tcp, open_tcp_listen, open_ticket_v1};
use portl_core::test_util::pair;
use portl_core::ticket::mint::mint_root;
use portl_core::ticket::schema::{Capabilities, PortRule, PortlTicket, TCP_LISTEN_CAP_BIT};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn tcp_forward_echo() -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = listener.local_addr()?.port();
    let echo_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        let mut buf = Vec::new();
        socket.read_to_end(&mut buf).await?;
        socket.write_all(&buf).await?;
        socket.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    });

    let (client, server) = pair().await?;
    let operator = Identity::new();
    let agent = start_agent(server.clone(), &operator).await?;
    let ticket = root_ticket(&operator, server.addr(), tcp_caps(port, port));

    let (connection, session) = open_ticket_v1(&client, &ticket, &[], &operator).await?;
    let (mut send, mut recv) = open_tcp(&connection, &session, "127.0.0.1", port).await?;
    send.write_all(b"hello over tcp").await?;
    send.finish()?;

    let mut echoed = Vec::new();
    AsyncReadExt::read_to_end(&mut recv, &mut echoed).await?;
    assert_eq!(echoed, b"hello over tcp");

    echo_task.await??;
    shutdown(connection, client, server, agent).await
}

#[tokio::test]
async fn tcp_forward_large_transfer_10mb_no_corruption() -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = listener.local_addr()?.port();
    let (digest_tx, digest_rx) = tokio::sync::oneshot::channel();
    let echo_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0_u8; 16 * 1024];
        loop {
            let read = socket.read(&mut buf).await?;
            if read == 0 {
                break;
            }
            hasher.update(&buf[..read]);
            socket.write_all(&buf[..read]).await?;
        }
        socket.shutdown().await?;
        let _ = digest_tx.send(hasher.finalize().to_vec());
        Ok::<_, anyhow::Error>(())
    });

    let payload = random_payload(10 * 1024 * 1024);
    let client_digest = Sha256::digest(&payload).to_vec();

    let (client, server) = pair().await?;
    let operator = Identity::new();
    let agent = start_agent(server.clone(), &operator).await?;
    let ticket = root_ticket(&operator, server.addr(), tcp_caps(port, port));

    let (connection, session) = open_ticket_v1(&client, &ticket, &[], &operator).await?;
    let (mut send, mut recv) = open_tcp(&connection, &session, "127.0.0.1", port).await?;
    let send_task = tokio::spawn(async move {
        send.write_all(&payload).await?;
        send.finish()?;
        Ok::<_, anyhow::Error>(())
    });

    let mut echoed = Vec::with_capacity(10 * 1024 * 1024);
    AsyncReadExt::read_to_end(&mut recv, &mut echoed).await?;
    send_task.await??;

    let echoed_digest = Sha256::digest(&echoed).to_vec();
    let server_digest = digest_rx.await.context("server digest channel")?;

    assert_eq!(client_digest, echoed_digest);
    assert_eq!(client_digest, server_digest);

    echo_task.await??;
    shutdown(connection, client, server, agent).await
}

#[tokio::test]
async fn tcp_preserves_server_data_sent_immediately_after_ack() -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = listener.local_addr()?.port();
    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        socket.write_all(b"HELLO\n").await?;

        let mut buf = [0_u8; 1024];
        loop {
            let read = socket.read(&mut buf).await?;
            if read == 0 {
                break;
            }
            socket.write_all(&buf[..read]).await?;
        }
        socket.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    });

    let (client, server) = pair().await?;
    let operator = Identity::new();
    let agent = start_agent(server.clone(), &operator).await?;
    let ticket = root_ticket(&operator, server.addr(), tcp_caps(port, port));

    let (connection, session) = open_ticket_v1(&client, &ticket, &[], &operator).await?;
    let (mut send, mut recv) = open_tcp(&connection, &session, "127.0.0.1", port).await?;

    let mut banner = [0_u8; 6];
    recv.read_exact(&mut banner).await?;
    assert_eq!(&banner, b"HELLO\n");

    send.write_all(b"echo").await?;
    send.finish()?;

    let mut echoed = Vec::new();
    AsyncReadExt::read_to_end(&mut recv, &mut echoed).await?;
    assert_eq!(echoed, b"echo");

    server_task.await??;
    shutdown(connection, client, server, agent).await
}

#[tokio::test]
async fn tcp_forward_propagates_eof_both_directions() -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = listener.local_addr()?.port();
    let (client_seen_tx, client_seen_rx) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        let (mut read_half, mut write_half) = socket.into_split();
        write_half.write_all(b"server hello").await?;
        write_half.shutdown().await?;

        let mut client_payload = Vec::new();
        read_half.read_to_end(&mut client_payload).await?;
        let _ = client_seen_tx.send(client_payload);
        Ok::<_, anyhow::Error>(())
    });

    let (client, server) = pair().await?;
    let operator = Identity::new();
    let agent = start_agent(server.clone(), &operator).await?;
    let ticket = root_ticket(&operator, server.addr(), tcp_caps(port, port));

    let (connection, session) = open_ticket_v1(&client, &ticket, &[], &operator).await?;
    let (mut send, mut recv) = open_tcp(&connection, &session, "127.0.0.1", port).await?;
    send.write_all(b"client hello").await?;
    send.finish()?;

    let mut server_payload = Vec::new();
    AsyncReadExt::read_to_end(&mut recv, &mut server_payload).await?;
    let client_payload = client_seen_rx.await.context("client payload channel")?;

    assert_eq!(server_payload, b"server hello");
    assert_eq!(client_payload, b"client hello");

    server_task.await??;
    shutdown(connection, client, server, agent).await
}

#[tokio::test]
async fn tcp_forward_preserves_resets_after_prefix() -> Result<()> {
    const PREFIX: &[u8] = b"prefix";

    tokio::time::timeout(Duration::from_secs(15), async {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let (client, server) = pair().await?;
        let operator = Identity::new();
        let agent = start_agent(server.clone(), &operator).await?;
        let ticket = root_ticket(&operator, server.addr(), tcp_caps(port, port));
        let (connection, session) = open_ticket_v1(&client, &ticket, &[], &operator).await?;

        let (send, mut recv) = open_tcp(&connection, &session, "127.0.0.1", port).await?;
        let (mut socket, _) = listener.accept().await?;
        socket.write_all(PREFIX).await?;
        let mut prefix = [0; PREFIX.len()];
        recv.read_exact(&mut prefix).await?;
        assert_eq!(&prefix, PREFIX);
        // The QUIC peer has the prefix; abort TCP without sending a FIN.
        socket.set_zero_linger()?;
        drop(socket);
        let quic_read = recv.read(&mut [0]).await;
        drop(send);

        let (mut send, _recv) = open_tcp(&connection, &session, "127.0.0.1", port).await?;
        let (mut socket, _) = listener.accept().await?;
        send.write_all(PREFIX).await?;
        let mut prefix = [0; PREFIX.len()];
        socket.read_exact(&mut prefix).await?;
        assert_eq!(&prefix, PREFIX);
        // The TCP peer has drained the prefix; reset QUIC without sending a FIN.
        send.reset(1_u32.into())?;
        let tcp_read = socket.read(&mut [0]).await;

        shutdown(connection, client, server, agent).await?;
        let pending = listener.into_std()?.accept();
        assert!(
            matches!(&pending, Err(error) if error.kind() == ErrorKind::WouldBlock),
            "unexpected additional destination dial or accept error: {pending:?}"
        );
        assert!(
            matches!(&quic_read, Err(error) if error.kind() == ErrorKind::ConnectionReset)
                && matches!(&tcp_read, Err(error) if error.kind() == ErrorKind::ConnectionReset),
            "expected resets, got TCP reset at QUIC: {quic_read:?}; QUIC reset at TCP: {tcp_read:?}"
        );
        Ok(())
    })
    .await
    .context("plain TCP reset propagation timed out")?
}

#[tokio::test]
async fn tcp_reverse_forward_preserves_half_close_and_reset() -> Result<()> {
    const HOST: &str = "127.0.0.1";
    const REQUEST: &[u8] = b"reverse request";
    const REPLY: &[u8] = b"delayed reply";
    const PREFIX: &[u8] = b"prefix before reset";

    tokio::time::timeout(Duration::from_secs(15), async {
        let (client, server) = pair().await?;
        let operator = Identity::new();
        let agent = start_agent(server.clone(), &operator).await?;
        let mut caps = tcp_caps(0, 0);
        caps.presence |= TCP_LISTEN_CAP_BIT;
        let ticket = root_ticket(&operator, server.addr(), caps);
        let (connection, session) = open_ticket_v1(&client, &ticket, &[], &operator).await?;
        let control = open_tcp_listen(&connection, &session, HOST, 0).await?;
        let port = control.bound_port;

        let mut socket = TcpStream::connect((HOST, port)).await?;
        let mut accepted = accept_tcp_reverse_once(&connection, &session, HOST, port).await?;
        socket.write_all(REQUEST).await?;
        socket.shutdown().await?;
        let mut request = [0; REQUEST.len()];
        accepted.recv.read_exact(&mut request).await?;
        assert_eq!(&request, REQUEST);
        assert_eq!(accepted.recv.read(&mut [0]).await?, 0);

        // Wait for the originator's EOF before sending the reply.
        accepted.send.write_all(REPLY).await?;
        accepted.send.finish()?;
        let mut reply = [0; REPLY.len()];
        socket.read_exact(&mut reply).await?;
        assert_eq!(&reply, REPLY);
        assert_eq!(socket.read(&mut [0]).await?, 0);

        let mut socket = TcpStream::connect((HOST, port)).await?;
        let mut accepted = accept_tcp_reverse_once(&connection, &session, HOST, port).await?;
        socket.write_all(PREFIX).await?;
        let mut prefix = [0; PREFIX.len()];
        accepted.recv.read_exact(&mut prefix).await?;
        assert_eq!(&prefix, PREFIX);
        socket.set_zero_linger()?;
        drop(socket);
        let reset = accepted.recv.read(&mut [0]).await;

        control.close()?;
        shutdown(connection, client, server, agent).await?;
        assert!(
            matches!(&reset, Err(error) if error.kind() == ErrorKind::ConnectionReset),
            "expected TCP reset at reverse QUIC stream, got {reset:?}"
        );
        Ok(())
    })
    .await
    .context("reverse TCP forwarding timed out")?
}

#[tokio::test]
async fn tcp_rejects_destination_not_permitted_by_caps() -> Result<()> {
    let (client, server) = pair().await?;
    let operator = Identity::new();
    let agent = start_agent(server.clone(), &operator).await?;
    let ticket = root_ticket(&operator, server.addr(), tcp_caps(22, 22));

    let (connection, session) = open_ticket_v1(&client, &ticket, &[], &operator).await?;
    let err = open_tcp(&connection, &session, "127.0.0.1", 80)
        .await
        .expect_err("tcp destination should be rejected");
    assert!(err.to_string().contains("rejected"));

    shutdown(connection, client, server, agent).await
}

async fn start_agent(
    server: portl_core::endpoint::Endpoint,
    operator: &Identity,
) -> Result<tokio::task::JoinHandle<Result<()>>> {
    let revocations_path = std::env::temp_dir().join(format!(
        "portl-agent-tcp-revocations-{}.json",
        rand::random::<u64>()
    ));
    run_task(AgentConfig {
        discovery: DiscoveryConfig::in_process(),
        trust_roots: vec![operator.verifying_key()],
        revocations_path: Some(revocations_path),
        endpoint: Some(server),
        ..AgentConfig::default()
    })
    .await
}

fn root_ticket(
    operator: &Identity,
    addr: iroh_base::EndpointAddr,
    caps: Capabilities,
) -> PortlTicket {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("unix time")
        .as_secs();
    mint_root(operator.signing_key(), addr, caps, now, now + 300, None).expect("mint root")
}

fn tcp_caps(port_min: u16, port_max: u16) -> Capabilities {
    Capabilities {
        presence: 0b0000_0010,
        shell: None,
        tcp: Some(vec![PortRule {
            host_glob: "127.0.0.1".to_owned(),
            port_min,
            port_max,
        }]),
        udp: None,
        fs: None,
        vpn: None,
        meta: None,
        unix: None,
    }
}

fn random_payload(len: usize) -> Vec<u8> {
    let mut payload = vec![0_u8; len];
    rand::thread_rng().fill_bytes(&mut payload);
    payload
}

async fn shutdown(
    connection: iroh::endpoint::Connection,
    client: portl_core::endpoint::Endpoint,
    server: portl_core::endpoint::Endpoint,
    agent: tokio::task::JoinHandle<Result<()>>,
) -> Result<()> {
    connection.close(0u32.into(), b"done");
    client.inner().close().await;
    server.inner().close().await;
    let join_result = tokio::time::timeout(Duration::from_secs(5), agent)
        .await
        .context("agent join timeout")?;
    let run_result = join_result.context("agent join error")?;
    run_result?;
    Ok(())
}
