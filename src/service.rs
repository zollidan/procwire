use std::{
    os::windows::ffi::OsStrExt,
    path::{Component, Path, Prefix},
};

use anyhow::{Context, Result, ensure};

use windows::{
    Win32::{
        Foundation::{
            ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
            ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE,
        },
        Storage::FileSystem::DELETE,
        System::Services::{
            CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
            OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
            SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
            SERVICE_KERNEL_DRIVER, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
            SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOP_PENDING,
            SERVICE_STOPPED, StartServiceW,
        },
    },
    core::{PCWSTR, w},
};

const DRIVER_NAME: PCWSTR = w!("ProcWire");

#[derive(Debug, PartialEq, Eq)]
pub enum DriverStatus {
    NotInstalled,
    Stopped,
    Running,
    StartPending,
    StopPending,
    Unknown(u32),
}

pub fn install_driver(path: &Path) -> Result<()> {
    let path = path
        .canonicalize()
        .with_context(|| format!("Cannot resolve driver path: {}", path.display()))?;
    let metadata = path
        .metadata()
        .with_context(|| format!("Cannot read driver file: {}", path.display()))?;
    ensure!(
        metadata.is_file()
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("sys")),
        "Expected a .sys file: {}",
        path.display()
    );

    let mut binary_path: Vec<u16> = path.as_os_str().encode_wide().collect();
    binary_path.push(0);
    // Pass a DOS drive path to SCM rather than canonicalize's \\?\C:\... spelling.
    let binary_path = match path.components().next() {
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimDisk(_)) => {
            &binary_path[4..]
        }
        _ => &binary_path[..],
    };

    let (result, close_result) = unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CREATE_SERVICE)?;
        let result = CreateServiceW(
            scm,
            DRIVER_NAME,
            DRIVER_NAME,
            SERVICE_QUERY_STATUS,
            SERVICE_KERNEL_DRIVER,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(binary_path.as_ptr()),
            None,
            None,
            None,
            None,
            None,
        )
        .and_then(|service| CloseServiceHandle(service));

        (result, CloseServiceHandle(scm))
    };

    match result {
        Err(error) if error.code() == ERROR_SERVICE_EXISTS.to_hresult() => {
            return Err(anyhow::Error::new(error).context("ProcWire is already registered"));
        }
        result => result?,
    }
    close_result?;
    Ok(())
}

pub fn uninstall_driver() -> Result<()> {
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)?;
        let result = match OpenServiceW(scm, DRIVER_NAME, DELETE.0) {
            Ok(service) => {
                let result = DeleteService(service);
                let close_result = CloseServiceHandle(service);
                match result {
                    Err(error) if error.code() == ERROR_SERVICE_MARKED_FOR_DELETE.to_hresult() => {
                        close_result
                    }
                    result => result.and(close_result),
                }
            }
            Err(error)
                if error.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult()
                    || error.code() == ERROR_SERVICE_MARKED_FOR_DELETE.to_hresult() =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        };
        let close_result = CloseServiceHandle(scm);

        result?;
        close_result?;
    }
    Ok(())
}

pub fn start_driver() -> Result<()> {
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)?;

        let result = OpenServiceW(scm, DRIVER_NAME, SERVICE_START).and_then(|service| {
            let start_result = StartServiceW(service, None);
            let close_result = CloseServiceHandle(service);

            match start_result {
                Err(error) if error.code() == ERROR_SERVICE_ALREADY_RUNNING.to_hresult() => {
                    close_result
                }
                result => result.and(close_result),
            }
        });

        let close_result = CloseServiceHandle(scm);

        result?;
        close_result?;
    }

    Ok(())
}

pub fn stop_driver() -> Result<()> {
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)?;

        let result = OpenServiceW(scm, DRIVER_NAME, SERVICE_STOP).and_then(|service| {
            let mut status = SERVICE_STATUS::default();

            let stop_result = ControlService(service, SERVICE_CONTROL_STOP, &mut status);

            let close_result = CloseServiceHandle(service);

            match stop_result {
                Err(error) if error.code() == ERROR_SERVICE_NOT_ACTIVE.to_hresult() => close_result,
                result => result.and(close_result),
            }
        });

        let close_result = CloseServiceHandle(scm);

        result?;
        close_result?;
    }

    Ok(())
}

pub fn status_driver() -> Result<DriverStatus> {
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)?;

        let result = OpenServiceW(scm, DRIVER_NAME, SERVICE_QUERY_STATUS).and_then(|service| {
            let mut status = SERVICE_STATUS::default();

            let query_result = QueryServiceStatus(service, &mut status);

            let close_result = CloseServiceHandle(service);

            query_result?;
            close_result?;

            Ok(status)
        });

        let close_result = CloseServiceHandle(scm);

        let status = match result {
            Ok(status) => match status.dwCurrentState {
                SERVICE_RUNNING => DriverStatus::Running,
                SERVICE_STOPPED => DriverStatus::Stopped,
                SERVICE_START_PENDING => DriverStatus::StartPending,
                SERVICE_STOP_PENDING => DriverStatus::StopPending,

                other => DriverStatus::Unknown(other.0),
            },

            Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => {
                DriverStatus::NotInstalled
            }

            Err(e) => return Err(e.into()),
        };

        close_result?;

        Ok(status)
    }
}
