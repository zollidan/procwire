use anyhow::{Result, ensure};
use std::mem::size_of;

use windows::{
    Win32::{
        Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GENERIC_READ},
        Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        },
        System::IO::DeviceIoControl,
    },
    core::w,
};

use crate::protocol::{PROCWIRE_IOCTL_GET_VERSION, PROCWIRE_VERSION};

pub fn get_version() -> Result<PROCWIRE_VERSION> {
    let handle = unsafe {
        CreateFileW(
            w!(r"\\.\ProcWire"),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|error| {
        if error.code() == ERROR_ACCESS_DENIED.to_hresult() {
            anyhow::Error::new(error).context("Access denied. Run ProcWire as administrator.")
        } else {
            error.into()
        }
    })?;

    let mut version = PROCWIRE_VERSION { Major: 0, Minor: 0 };

    let mut bytes_returned = 0u32;

    let result = unsafe {
        DeviceIoControl(
            handle,
            PROCWIRE_IOCTL_GET_VERSION,
            None,
            0,
            Some((&mut version as *mut PROCWIRE_VERSION).cast()),
            size_of::<PROCWIRE_VERSION>() as u32,
            Some(&mut bytes_returned),
            None,
        )
    };

    let close_result = unsafe { CloseHandle(handle) };

    result?;
    close_result?;

    ensure!(
        bytes_returned as usize == size_of::<PROCWIRE_VERSION>(),
        "Invalid response size"
    );

    Ok(version)
}

