mod capture;
mod driver;
mod protocol;
mod service;

use std::path::PathBuf;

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

    Ping,

    /// Control passive observation of outbound IPv4 connections
    Sniff {
        #[command(subcommand)]
        command: SniffCommands,
    },

    Monitor {
        #[arg(long)]
        pid: Option<u32>,

        #[arg(long)]
        process: Option<String>,
    },
}

#[derive(Subcommand)]
enum DriverCommands {
    Install {
        #[arg(long)]
        path: PathBuf,
    },
    Uninstall,
    Start,
    Stop,
    Status,
}

#[derive(Subcommand)]
enum SniffCommands {
    /// Record outbound IPv4 connection events to a JSON Lines file
    Start {
        /// Path to a new output file
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Stop the running capture and let the writer drain queued events
    ///
    /// Can be run from another administrator terminal.
    Stop,
}

fn main() -> anyhow::Result<()> {
    let cli = ProcWireCli::parse();

    match cli.command {
        Commands::Driver { command } => match command {
            DriverCommands::Install { path } => {
                service::install_driver(&path).context("Failed to install driver")?;
                println!("Driver registered.");
            }
            DriverCommands::Uninstall => {
                service::uninstall_driver().context("Failed to uninstall driver")?;
                println!("Driver registration removal request succeeded.");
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

        Commands::Sniff { command } => match command {
            SniffCommands::Start { output } => {
                capture::write_to_file(&output)?;
            }
            SniffCommands::Stop => {
                driver::stop_capture().context("Failed to stop sniffing")?;
                println!("Sniffing stopped.");
            }
        },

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
