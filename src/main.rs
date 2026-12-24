mod driver;
mod protocol;
mod service;

use anyhow::Context;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "procwire",
    version,
    about = "Windows process-aware network traffic analyzer"
)]
struct ProcWireCli {
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Driver {
        #[command(subcommand)]
        command: DriverCommands,
    },

    /// Check communication with the driver
    Ping,

    /// Monitor network traffic in real time
    Monitor {
        /// Filter traffic by process ID
        #[arg(long)]
        pid: Option<u32>,

        /// Filter traffic by process name
        #[arg(long)]
        process: Option<String>,
    },
}

#[derive(Subcommand)]
enum DriverCommands {
    Install,
    Uninstall,
    Start,
    Stop,
    Status,
}

fn main() -> anyhow::Result<()> {
    let cli = ProcWireCli::parse();

    match cli.command {
        Commands::Driver { command } => match command {
            DriverCommands::Install => {
                println!("Installing ProcWire driver...");
            }
            DriverCommands::Uninstall => {
                println!("Uninstalling ProcWire driver...");
            }
            DriverCommands::Start => {
                println!("Starting ProcWire driver...");
                service::start_driver().context("Failed to start driver")?;
                println!("Driver is running.");
            }
            DriverCommands::Stop => {
                println!("Stopping ProcWire driver...");
                service::stop_driver().context("Failed to stop driver")?;
                println!("Driver stop request succeeded.");
            }
            DriverCommands::Status => {
                let status = service::status_driver()?;
                println!("Driver status: {:?}", status);
            }
        },

        Commands::Ping => {
            let version = driver::get_version()?;

            println!("Driver connected");
            println!("Protocol version: {}.{}", version.Major, version.Minor);
        }

        Commands::Monitor { pid, process } => {
            println!("Starting network monitor...");

            if let Some(pid) = pid {
                println!("PID filter: {pid}");
            }

            if let Some(process) = process {
                println!("Process filter: {process}");
            }
        }
    }

    Ok(())
}
