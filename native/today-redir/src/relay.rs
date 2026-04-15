use std::io;
use std::net::{Shutdown, TcpStream};
use std::thread;

pub fn relay_bidirectional(
    mut downstream: TcpStream,
    mut upstream: TcpStream,
) -> Result<(), String> {
    downstream
        .set_read_timeout(None)
        .and_then(|_| downstream.set_write_timeout(None))
        .map_err(|e| e.to_string())?;
    upstream
        .set_read_timeout(None)
        .and_then(|_| upstream.set_write_timeout(None))
        .map_err(|e| e.to_string())?;

    let mut downstream_reader = downstream.try_clone().map_err(|e| e.to_string())?;
    let mut upstream_writer = upstream.try_clone().map_err(|e| e.to_string())?;

    let client_to_upstream = thread::spawn(move || -> Result<(), String> {
        io::copy(&mut downstream_reader, &mut upstream_writer)
            .map_err(|e| format!("client->upstream copy failed: {e}"))?;
        ignore_shutdown_error(upstream_writer.shutdown(Shutdown::Write));
        Ok(())
    });

    io::copy(&mut upstream, &mut downstream)
        .map_err(|e| format!("upstream->client copy failed: {e}"))?;
    ignore_shutdown_error(downstream.shutdown(Shutdown::Write));

    client_to_upstream
        .join()
        .map_err(|_| "relay thread panicked".to_string())?
}

fn ignore_shutdown_error(result: Result<(), io::Error>) {
    if let Err(err) = result {
        if err.kind() != io::ErrorKind::NotConnected {
            let _ = err;
        }
    }
}
