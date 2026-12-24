use std::{
    fs::OpenOptions,
    io::{BufWriter, Write},
    net::Ipv4Addr,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

use anyhow::{Context, Result};
use windows::{
    Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler},
    core::BOOL,
};

use crate::{driver::Capture, protocol::PROCWIRE_CAPTURE_BATCH};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn console_handler(event: u32) -> BOOL {
    if matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        STOP_REQUESTED.store(true, Ordering::Relaxed);
        return true.into();
    }
    false.into()
}

pub fn write_to_file(path: &Path) -> Result<()> {
    unsafe { SetConsoleCtrlHandler(Some(console_handler), true) }
        .context("Cannot register the console handler")?;

    let capture = Capture::start().context("Failed to start sniffing")?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("Cannot create capture file: {}", path.display()))?;
    let mut writer = BufWriter::new(file);
    eprintln!(
        "Writing connection events to {}. Press Ctrl+C to stop.",
        path.display()
    );

    loop {
        if STOP_REQUESTED.swap(false, Ordering::Relaxed) {
            capture.stop().context("Failed to stop sniffing")?;
        }

        let batch = capture.read().context("Failed to read connection events")?;
        write_batch(&mut writer, &batch)
            .and_then(|()| writer.flush())
            .with_context(|| format!("Cannot write capture file: {}", path.display()))?;

        let count = batch.Count as usize;
        if batch.Active == 0 && count < batch.Events.len() {
            return Ok(());
        }
        if count < batch.Events.len() {
            thread::sleep(Duration::from_millis(100));
        }
    }
}

fn write_batch(writer: &mut impl Write, batch: &PROCWIRE_CAPTURE_BATCH) -> std::io::Result<()> {
    for event in &batch.Events[..batch.Count as usize] {
        write!(writer, "{{\"kind\":\"connection_attempt\",\"pid\":")?;
        if event.HasProcessId != 0 {
            write!(writer, "{}", event.ProcessId)?;
        } else {
            writer.write_all(b"null")?;
        }
        writeln!(
            writer,
            ",\"remote_ip\":\"{}\",\"remote_port\":{},\"protocol\":{}}}",
            Ipv4Addr::from(event.RemoteAddress),
            event.RemotePort,
            event.Protocol,
        )?;
    }
    if batch.Dropped != 0 {
        writeln!(
            writer,
            "{{\"kind\":\"dropped\",\"count\":{}}}",
            batch.Dropped
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{PROCWIRE_CAPTURE_BATCH_SIZE, PROCWIRE_CONNECTION_EVENT};

    #[test]
    fn writes_connection_metadata_and_reports_dropped_events() {
        let event = PROCWIRE_CONNECTION_EVENT {
            ProcessId: 42,
            RemoteAddress: 0xc000_0201,
            RemotePort: 443,
            Protocol: 6,
            HasProcessId: 1,
        };
        let mut batch = PROCWIRE_CAPTURE_BATCH {
            Dropped: 3,
            Count: 2,
            Active: 0,
            Events: [event; PROCWIRE_CAPTURE_BATCH_SIZE as usize],
        };
        batch.Events[1].HasProcessId = 0;
        let mut output = Vec::new();

        write_batch(&mut output, &batch).unwrap();

        assert_eq!(
            String::from_utf8(output).unwrap(),
            concat!(
                "{\"kind\":\"connection_attempt\",\"pid\":42,\"remote_ip\":\"192.0.2.1\",\"remote_port\":443,\"protocol\":6}\n",
                "{\"kind\":\"connection_attempt\",\"pid\":null,\"remote_ip\":\"192.0.2.1\",\"remote_port\":443,\"protocol\":6}\n",
                "{\"kind\":\"dropped\",\"count\":3}\n",
            )
        );
    }
}
