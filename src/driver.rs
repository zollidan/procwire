use anyhow::{ensure, Result};
use std::mem::size_of;

use windows::{
    core::w,
    Win32::{
        Foundation::{CloseHandle, GENERIC_READ},
        Storage::FileSystem::{
            CreateFileW,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ,
            FILE_SHARE_WRITE,
            OPEN_EXISTING,
        },
        System::IO::DeviceIoControl,
    },
};

use crate::protocol::{
    PROCWIRE_IOCTL_GET_VERSION,
    PROCWIRE_VERSION,
};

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
        )?
    };

    let mut version = PROCWIRE_VERSION {
        Major: 0,
        Minor: 0,
    };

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