use anyhow::{Context, Result, ensure};
use std::{
    ffi::c_void,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
};

use windows::{
    Win32::{
        Foundation::{ERROR_ACCESS_DENIED, GENERIC_READ, GENERIC_WRITE, HANDLE},
        Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        },
        System::IO::DeviceIoControl,
    },
    core::w,
};

use crate::protocol::{
    PROCWIRE_CAPTURE_BATCH, PROCWIRE_IOCTL_GET_VERSION, PROCWIRE_IOCTL_READ_CAPTURE,
    PROCWIRE_IOCTL_START_CAPTURE, PROCWIRE_IOCTL_STOP_CAPTURE, PROCWIRE_PROTOCOL_MAJOR,
    PROCWIRE_PROTOCOL_MINOR, PROCWIRE_VERSION,
};

fn open_device(access: u32) -> Result<OwnedHandle> {
    let handle = unsafe {
        CreateFileW(
            w!(r"\\.\ProcWire"),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|error| -> anyhow::Error {
        if error.code() == ERROR_ACCESS_DENIED.to_hresult() {
            anyhow::Error::new(error).context("Access denied. Run ProcWire as administrator.")
        } else {
            error.into()
        }
    })?;
    // CreateFileW returned a new handle owned by this process.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle.0) })
}

pub fn get_version() -> Result<PROCWIRE_VERSION> {
    let handle = open_device(GENERIC_READ.0)?;
    read_version(&handle)
}

fn read_version(handle: &OwnedHandle) -> Result<PROCWIRE_VERSION> {
    let mut version = PROCWIRE_VERSION { Major: 0, Minor: 0 };
    let bytes_returned = unsafe {
        ioctl(
            handle,
            PROCWIRE_IOCTL_GET_VERSION,
            Some((&raw mut version).cast()),
            size_of::<PROCWIRE_VERSION>() as u32,
        )?
    };

    ensure!(
        bytes_returned as usize == size_of::<PROCWIRE_VERSION>(),
        "Invalid response size"
    );

    Ok(version)
}

// The output pointer, when provided, must be writable for output_size bytes.
unsafe fn ioctl(
    handle: &OwnedHandle,
    code: u32,
    output: Option<*mut c_void>,
    output_size: u32,
) -> Result<u32> {
    let mut bytes_returned = 0;
    unsafe {
        DeviceIoControl(
            HANDLE(handle.as_raw_handle()),
            code,
            None,
            0,
            output,
            output_size,
            Some(&mut bytes_returned),
            None,
        )?;
    }
    Ok(bytes_returned)
}

pub struct Capture(OwnedHandle);

impl Capture {
    pub fn start() -> Result<Self> {
        let handle = open_device(GENERIC_READ.0 | GENERIC_WRITE.0)?;
        let version = read_version(&handle)?;
        ensure!(
            u32::from(version.Major) == PROCWIRE_PROTOCOL_MAJOR
                && u32::from(version.Minor) >= PROCWIRE_PROTOCOL_MINOR,
            "Capture requires driver protocol {}.{} or newer within the same major version; found {}.{}",
            PROCWIRE_PROTOCOL_MAJOR,
            PROCWIRE_PROTOCOL_MINOR,
            version.Major,
            version.Minor
        );
        unsafe { ioctl(&handle, PROCWIRE_IOCTL_START_CAPTURE, None, 0) }?;
        Ok(Self(handle))
    }

    pub fn read(&self) -> Result<PROCWIRE_CAPTURE_BATCH> {
        // All batch fields are integers or arrays of integer-only records.
        let mut batch: PROCWIRE_CAPTURE_BATCH = unsafe { std::mem::zeroed() };
        let size = size_of::<PROCWIRE_CAPTURE_BATCH>() as u32;
        let bytes_returned = unsafe {
            ioctl(
                &self.0,
                PROCWIRE_IOCTL_READ_CAPTURE,
                Some((&raw mut batch).cast()),
                size,
            )?
        };
        ensure!(
            bytes_returned == size && batch.Count as usize <= batch.Events.len(),
            "Invalid capture response"
        );
        Ok(batch)
    }

    pub fn stop(&self) -> Result<()> {
        unsafe { ioctl(&self.0, PROCWIRE_IOCTL_STOP_CAPTURE, None, 0) }?;
        Ok(())
    }
}

pub fn stop_capture() -> Result<()> {
    let handle = open_device(GENERIC_WRITE.0).context("Cannot open the ProcWire driver device")?;
    unsafe { ioctl(&handle, PROCWIRE_IOCTL_STOP_CAPTURE, None, 0) }?;
    Ok(())
}
