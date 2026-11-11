use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
};

use clap::Parser as _;

/// Extract or verify a Stern Pinball software update package
///
/// Update files can be provided as the path to a single .spk file,
/// the path to a directory containing the split update files (.spk.OOX.00{1,2,...}),
/// the path to the first of the spilt update files (.spk.OON.000),
/// or the path to a .zip file containing either.
#[derive(Debug, clap::Parser)]
#[clap(version, about)]
struct Args {
    #[command(subcommand)]
    command: Commands,
}

/// The update to operate on, and how to open it.
#[derive(Debug, clap::Args)]
struct UpdateArgs {
    /// The update to open.
    ///
    /// This can be the path to a single .spk file, the path to a directory
    /// containing the split update files (.spk.OOX.00{1,2,...}),
    /// the path to the first of the spilt update files (.spk.OON.000),
    /// or the path to a .zip file containing either.
    path: PathBuf,

    /// Key file used to unlock LUKS2 encrypted updates (Spike 3).
    ///
    /// Tried as a keyslot passphrase first, then as the raw volume key.
    #[arg(short, long, name = "KEY_FILE")]
    key_file: Option<PathBuf>,
}

impl UpdateArgs {
    fn open(&self) -> anyhow::Result<spike_spk::SPKFile<'static>> {
        let key = self
            .key_file
            .as_deref()
            .map(std::fs::read)
            .transpose()
            .map_err(|err| anyhow::anyhow!("Failed to read key file: {err}"))?;

        if spike_spk::InputKind::of(&self.path)? == spike_spk::InputKind::Zip {
            eprintln!("Decompressing update from {}...", self.path.display());
        }
        Ok(spike_spk::SPKFile::open_with_key(
            &self.path,
            key.as_deref(),
        )?)
    }
}

trait Command {
    fn run(&self) -> anyhow::Result<()>;
}

#[derive(Debug, clap::Subcommand)]
enum Commands {
    /// Verify the contents of a SPK file.
    Verify(VerifyCommand),
    /// Extract the contents of a SPK file.
    Extract(ExtractCommand),
}

impl Command for Commands {
    fn run(&self) -> anyhow::Result<()> {
        match self {
            Commands::Verify(cmd) => cmd.run(),
            Commands::Extract(cmd) => cmd.run(),
        }
    }
}

#[derive(Debug, clap::Args)]
struct VerifyCommand {
    #[command(flatten)]
    update: UpdateArgs,
}

impl Command for VerifyCommand {
    fn run(&self) -> anyhow::Result<()> {
        let mut file = self.update.open()?;
        spike_spk::verify::verify(&mut file)
    }
}

#[derive(Debug, clap::Args)]
struct ExtractCommand {
    #[command(flatten)]
    update: UpdateArgs,

    /// The directory to extract the files to.
    ///
    /// If not specified, the files will be extracted to a directory alongside the SPK file.
    #[arg(short, long, name = "DIR")]
    output: Option<PathBuf>,
}

fn file_name_prefix(path: &Path) -> Option<&OsStr> {
    let file_name = path.file_name()?.to_str()?;
    let i = match file_name[1..].find('.') {
        Some(i) => i + 1,
        None => return None,
    };
    Some(file_name[..i].as_ref())
}

impl Command for ExtractCommand {
    fn run(&self) -> anyhow::Result<()> {
        let path = std::path::absolute(&self.update.path)?;
        let mut file = self.update.open()?;

        let prefix = file_name_prefix(&path).ok_or_else(|| {
            anyhow::anyhow!(
                "Could not determine file name prefix from path: {}",
                path.display()
            )
        })?;

        let output_directory = self
            .output
            .as_deref()
            .or_else(|| path.parent())
            .map(|p| p.join(prefix))
            .ok_or_else(|| anyhow::anyhow!("No output directory specified and default output directory could not be computed"))?;

        spike_spk::extract::extract(&mut file, &output_directory)
    }
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    args.command.run()
}
