mod driver;
mod protocol;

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
    /// Install the kernel driver
    Install,

    /// Uninstall the kernel driver
    Uninstall,

    /// Start the kernel driver
    Start,

    /// Stop the kernel driver
    Stop,

    /// Display the current driver status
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
            }
            DriverCommands::Stop => {
                println!("Stopping ProcWire driver...");
            }
            DriverCommands::Status => {
                println!("Checking driver status...");
            }
        },

        Commands::Ping => {
            let version = driver::get_version()?;

            println!("Driver connected");
            println!(
                "Protocol version: {}.{}",
                version.Major,
                version.Minor
            );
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