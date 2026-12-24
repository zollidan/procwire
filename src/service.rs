use anyhow::Result;

use windows::{
    Win32::{
        Foundation::{
            ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE,
        },
        System::Services::{
            CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
            SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
            SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP,
            SERVICE_STOP_PENDING, SERVICE_STOPPED, StartServiceW,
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
