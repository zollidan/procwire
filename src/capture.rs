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
const WINDOWS_TO_UNIX_EPOCH_MS: i64 = 11_644_473_600_000;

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
        let timestamp_unix_ms = (event.Timestamp100ns / 10_000) as i64 - WINDOWS_TO_UNIX_EPOCH_MS;
        write!(
            writer,
            "{{\"kind\":\"connection_attempt\",\"timestamp_unix_ms\":{timestamp_unix_ms},\"pid\":"
        )?;
        if event.HasProcessId != 0 {
            write!(writer, "{}", event.ProcessId)?;
        } else {
            writer.write_all(b"null")?;
        }
        write!(
            writer,
            ",\"local_ip\":\"{}\",\"local_port\":{},\"remote_ip\":\"{}\",\"remote_port\":{},\"protocol\":{}",
            Ipv4Addr::from(event.LocalAddress),
            event.LocalPort,
            Ipv4Addr::from(event.RemoteAddress),
            event.RemotePort,
            event.Protocol,
        )?;

        let path = event
            .ProcessPath
            .get(..usize::from(event.ProcessPathLength))
            .filter(|units| event.HasProcessPath != 0 && !units.is_empty())
            .map(String::from_utf16_lossy);
        let truncated = event.ProcessPathTruncated != 0;
        let application = path
            .as_deref()
            .filter(|_| !truncated)
            .and_then(|path| path.rsplit(['\\', '/']).next())
            .filter(|name| !name.is_empty());

        writer.write_all(b",\"application\":")?;
        write_json_string(writer, application)?;
        writer.write_all(b",\"process_path\":")?;
        write_json_string(writer, path.as_deref())?;
        writeln!(writer, ",\"process_path_truncated\":{truncated}}}")?;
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

fn write_json_string(writer: &mut impl Write, value: Option<&str>) -> std::io::Result<()> {
    let Some(value) = value else {
        return writer.write_all(b"null");
    };

    writer.write_all(b"\"")?;
    for character in value.chars() {
        match character {
            '"' => writer.write_all(b"\\\"")?,
            '\\' => writer.write_all(b"\\\\")?,
            '\0'..='\u{1f}' => write!(writer, "\\u{:04x}", u32::from(character))?,
            _ => writer.write_all(character.encode_utf8(&mut [0; 4]).as_bytes())?,
        }
    }
    writer.write_all(b"\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        PROCWIRE_CAPTURE_BATCH_SIZE, PROCWIRE_CONNECTION_EVENT, PROCWIRE_MAX_PATH,
    };

    #[test]
    fn writes_connection_metadata_and_reports_dropped_events() {
        let mut event = PROCWIRE_CONNECTION_EVENT {
            ProcessId: 42,
            RemoteAddress: 0xc000_0201,
            RemotePort: 443,
            Protocol: 6,
            HasProcessId: 1,
            Timestamp100ns: 116_444_736_012_340_000,
            LocalAddress: 0xc633_6402,
            LocalPort: 50_123,
            Reserved: 0,
            ProcessPathLength: 0,
            HasProcessPath: 1,
            ProcessPathTruncated: 0,
            ProcessPath: [0; PROCWIRE_MAX_PATH as usize],
            ReservedTail: 0,
        };
        let path: Vec<u16> = r"\Device\Volume\тест.exe".encode_utf16().collect();
        event.ProcessPath[..path.len()].copy_from_slice(&path);
        event.ProcessPathLength = path.len() as u16;
        let mut batch = PROCWIRE_CAPTURE_BATCH {
            Dropped: 3,
            Count: 3,
            Active: 0,
            Events: [event; PROCWIRE_CAPTURE_BATCH_SIZE as usize],
        };
        batch.Events[1].HasProcessId = 0;
        batch.Events[1].HasProcessPath = 0;
        batch.Events[2].ProcessPathTruncated = 1;
        let mut output = Vec::new();

        write_batch(&mut output, &batch).unwrap();

        assert_eq!(
            String::from_utf8(output).unwrap(),
            concat!(
                "{\"kind\":\"connection_attempt\",\"timestamp_unix_ms\":1234,\"pid\":42,",
                "\"local_ip\":\"198.51.100.2\",\"local_port\":50123,\"remote_ip\":\"192.0.2.1\",\"remote_port\":443,\"protocol\":6,",
                r#""application":"тест.exe","process_path":"\\Device\\Volume\\тест.exe","process_path_truncated":false}"#,
                "\n",
                "{\"kind\":\"connection_attempt\",\"timestamp_unix_ms\":1234,\"pid\":null,",
                "\"local_ip\":\"198.51.100.2\",\"local_port\":50123,\"remote_ip\":\"192.0.2.1\",\"remote_port\":443,\"protocol\":6,",
                "\"application\":null,\"process_path\":null,\"process_path_truncated\":false}\n",
                "{\"kind\":\"connection_attempt\",\"timestamp_unix_ms\":1234,\"pid\":42,",
                "\"local_ip\":\"198.51.100.2\",\"local_port\":50123,\"remote_ip\":\"192.0.2.1\",\"remote_port\":443,\"protocol\":6,",
                r#""application":null,"process_path":"\\Device\\Volume\\тест.exe","process_path_truncated":true}"#,
                "\n",
                "{\"kind\":\"dropped\",\"count\":3}\n",
            )
        );
    }
}
