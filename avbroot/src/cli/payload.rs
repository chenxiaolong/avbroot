// SPDX-FileCopyrightText: 2024-2026 Andrew Gunnerson
// SPDX-License-Identifier: GPL-3.0-only

use std::{
    collections::HashMap,
    ffi::OsString,
    fs::{self, File},
    io::{BufReader, BufWriter, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

use anyhow::{Context, Result, anyhow, bail};
use tracing::info;
use winnow_args::{Args, Subcommand};

use crate::{
    cli::ota,
    crypto::{self, PassphraseSource, SigningMethod, SigningPrivateKey},
    format::{
        care_map,
        payload::{InstallOperationAlgo, PayloadHeader, PayloadWriter},
    },
    path::PathExt,
    protobuf::recovery_update_verifier::CareMap,
    stream::{self, SectionReader, UserPosFile},
};

fn open_raw_reader(path: &Path) -> Result<File> {
    File::open(path).with_context(|| format!("Failed to open payload for reading: {path:?}"))
}

fn open_reader(path: &Path) -> Result<(BufReader<File>, PayloadHeader)> {
    let mut reader = open_raw_reader(path).map(BufReader::new)?;
    let header = PayloadHeader::from_reader(&mut reader)
        .with_context(|| format!("Failed to read payload header: {path:?}"))?;

    Ok((reader, header))
}

fn open_raw_writer(path: &Path) -> Result<BufWriter<File>> {
    File::create(path)
        .map(BufWriter::new)
        .with_context(|| format!("Failed to open payload for writing: {path:?}"))
}

fn open_writer(
    path: &Path,
    header: PayloadHeader,
    key: SigningPrivateKey,
    method: SigningMethod,
) -> Result<PayloadWriter<BufWriter<File>>> {
    let writer = open_raw_writer(path)?;
    let payload_writer = PayloadWriter::new(writer, header, key, method)
        .with_context(|| format!("Failed to write payload header: {path:?}"))?;

    Ok(payload_writer)
}

fn read_info(path: &Path) -> Result<PayloadHeader> {
    let data = fs::read_to_string(path)
        .with_context(|| format!("Failed to read payload info TOML: {path:?}"))?;
    let info = toml::de::from_str(&data)
        .with_context(|| format!("Failed to parse payload info TOML: {path:?}"))?;

    Ok(info)
}

fn write_info(path: &Path, manifest: &PayloadHeader) -> Result<()> {
    let data = toml::ser::to_string_pretty(manifest)
        .with_context(|| format!("Failed to serialize payload info TOML: {path:?}"))?;
    fs::write(path, data)
        .with_context(|| format!("Failed to write payload info TOML: {path:?}"))?;

    Ok(())
}

fn display_header(quiet: bool, header: &PayloadHeader) {
    if !quiet {
        println!("{header:#?}");
    }
}

fn load_key(group: &KeyGroup) -> Result<(SigningPrivateKey, SigningMethod)> {
    let source = PassphraseSource::new(
        &group.key,
        group.pass_file.as_deref(),
        group.pass_env_var.as_deref(),
    );
    let signing_key = if let Some(helper) = &group.signing_helper {
        let public_key = crypto::read_pem_public_key_file(&group.key)
            .with_context(|| format!("Failed to load key: {:?}", group.key))?;

        SigningPrivateKey::External {
            program: helper.clone(),
            public_key_file: group.key.clone(),
            public_key,
            passphrase_source: source,
        }
    } else {
        crypto::read_pem_private_key_file(&group.key, &source)
            .with_context(|| format!("Failed to load key: {:?}", group.key))?
    };

    Ok((signing_key, group.signing_method))
}

#[allow(clippy::too_many_arguments)]
pub fn unpack_payload(
    quiet: bool,
    output_info: &Path,
    output_images: &Path,
    no_output_images: bool,
    skeleton: bool,
    reader: &File,
    payload_offset: u64,
    payload_size: u64,
    cancel_signal: &AtomicBool,
) -> Result<()> {
    let section_reader = SectionReader::new(reader, payload_offset, payload_size)
        .context("Failed to directly open payload section")?;
    let header =
        PayloadHeader::from_reader(section_reader).context("Failed to read payload header")?;

    display_header(quiet, &header);

    write_info(output_info, &header)?;

    if !no_output_images {
        fs::create_dir_all(output_images)
            .with_context(|| format!("Failed to create directory: {output_images:?}"))?;

        if skeleton {
            for partition in &header.manifest.partitions {
                let name = &partition.partition_name;
                let path = output_images.join_single(format!("{name}.img"))?;
                let size = partition
                    .new_partition_info
                    .as_ref()
                    .and_then(|info| info.size)
                    .ok_or_else(|| anyhow!("Size not found for partition: {name}"))?;

                let file = File::create(&path)
                    .with_context(|| format!("Failed to create file: {path:?}"))?;

                file.set_len(size)
                    .with_context(|| format!("Failed to truncate file: {path:?}"))?;
            }
        } else {
            if !header.is_full_ota() {
                bail!("Cannot extract images from a delta payload");
            }

            ota::extract_payload(
                reader,
                output_images,
                payload_offset,
                payload_size,
                &header,
                &header
                    .manifest
                    .partitions
                    .iter()
                    .map(|p| &p.partition_name)
                    .cloned()
                    .collect(),
                cancel_signal,
            )?;
        }
    }

    Ok(())
}

fn unpack_subcommand(
    payload_cli: &PayloadCli,
    cli: &UnpackCli,
    cancel_signal: &AtomicBool,
) -> Result<()> {
    let mut reader = open_raw_reader(&cli.input)?;
    let payload_size = reader
        .seek(SeekFrom::End(0))
        .with_context(|| format!("Failed to get file size: {:?}", cli.input))?;

    unpack_payload(
        payload_cli.quiet,
        &cli.output_info,
        &cli.output_images,
        cli.no_output_images,
        cli.skeleton,
        &reader,
        0,
        payload_size,
        cancel_signal,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn pack_payload(
    quiet: bool,
    input_info: &Path,
    input_images: &Path,
    op_algo: InstallOperationAlgo,
    writer: &mut dyn Write,
    signing_key: &SigningPrivateKey,
    method: SigningMethod,
    cancel_signal: &AtomicBool,
) -> Result<(PayloadHeader, String, CareMap)> {
    let mut header = read_info(input_info)?;

    // Pre-open all of the image files.
    let input_files = header
        .manifest
        .partitions
        .iter()
        .map(|p| {
            let path = input_images.join_single(format!("{}.img", p.partition_name))?;
            let file = File::open(&path)
                .map(Arc::new)
                .with_context(|| format!("Failed to open file: {path:?}"))?;

            Ok((p.partition_name.clone(), file))
        })
        .collect::<Result<HashMap<_, _>>>()?;

    let mut care_map = CareMap::default();

    for (name, input_file) in &input_files {
        let Some(dpm) = &header.manifest.dynamic_partition_metadata else {
            break;
        };
        if !dpm.vabc_enabled() {
            break;
        }

        if !dpm.groups.iter().any(|g| g.partition_names.contains(name)) {
            continue;
        }

        header
            .manifest
            .partitions
            .iter_mut()
            .find(|p| p.partition_name == *name)
            .unwrap()
            .estimate_cow_size = Some(0);

        ota::recow_image(name, input_file, &mut header, cancel_signal)?;

        let partition_info = care_map::generate_partition_info(
            &mut UserPosFile::new(input_file),
            header.manifest.block_size(),
            name,
        )?;
        care_map.partitions.push(partition_info);
    }

    care_map::normalize(&mut care_map);

    // Compress the images and compute the list of install operations for
    // insertion into the payload header. The compressed data is stored in new
    // temp files and the original input files are dropped.
    let mut compressed_files = input_files
        .into_iter()
        .map(|(name, mut input_file)| {
            ota::compress_image(
                &name,
                &mut input_file,
                &mut header,
                Some(op_algo),
                None,
                cancel_signal,
            )
            .with_context(|| format!("Failed to compress image: {name}"))?;

            Ok((name, input_file))
        })
        .collect::<Result<HashMap<_, _>>>()?;

    info!("Generating new OTA payload");

    // Now we can write the actual payload. With everything precomputed, this is
    // mostly just a simple copy.
    let mut payload_writer =
        PayloadWriter::new(writer, header.clone(), signing_key.clone(), method)
            .context("Failed to write payload header")?;

    while payload_writer
        .begin_next_operation()
        .context("Failed to begin next payload blob entry")?
    {
        let name = payload_writer.partition().unwrap().partition_name.clone();
        let operation = payload_writer.operation().unwrap();

        let Some(data_length) = operation.data_length else {
            // Otherwise, this is a ZERO/DISCARD operation.
            continue;
        };

        let pi = payload_writer.partition_index().unwrap();
        let oi = payload_writer.operation_index().unwrap();
        let orig_partition = &header.manifest.partitions[pi];
        let orig_operation = &orig_partition.operations[oi];
        let data_offset = orig_operation
            .data_offset
            .ok_or_else(|| anyhow!("Missing data_offset in partition #{pi} operation #{oi}"))?;

        // The compressed chunks are laid out sequentially and data_offset is
        // set to the offset within that file.
        let Some(input_file) = compressed_files.get_mut(&name) else {
            unreachable!("Compressed data not found for image: {name}");
        };

        input_file
            .seek(SeekFrom::Start(data_offset))
            .with_context(|| format!("Failed to seek image: {name}"))?;

        stream::copy_n(input_file, &mut payload_writer, data_length, cancel_signal)
            .with_context(|| format!("Failed to copy from replacement image: {name}"))?;
    }

    let (_, header, properties) = payload_writer
        .finish()
        .context("Failed to finalize payload")?;

    // Display the header information now that it has been finalized.
    display_header(quiet, &header);

    Ok((header, properties, care_map))
}

fn pack_subcommand(
    payload_cli: &PayloadCli,
    cli: &PackCli,
    cancel_signal: &AtomicBool,
) -> Result<()> {
    let (signing_key, method) = load_key(&cli.key)?;

    let mut writer = open_raw_writer(&cli.output)?;

    let (_, properties, _) = pack_payload(
        payload_cli.quiet,
        &cli.input_info,
        &cli.input_images,
        cli.op_algo,
        &mut writer,
        &signing_key,
        method,
        cancel_signal,
    )?;

    writer.into_inner().context("Failed to flush payload")?;

    // Optionally, write payload_properties.txt.
    if let Some(path) = &cli.output_properties {
        fs::write(path, properties)
            .with_context(|| format!("Failed to write payload properties: {path:?}"))?;
    }

    Ok(())
}

fn repack_subcommand(
    payload_cli: &PayloadCli,
    cli: &RepackCli,
    cancel_signal: &AtomicBool,
) -> Result<()> {
    let (signing_key, method) = load_key(&cli.key)?;

    let (mut reader, header) = open_reader(&cli.input)?;

    info!("Generating new OTA payload");

    let mut payload_writer = open_writer(&cli.output, header.clone(), signing_key, method)?;

    while payload_writer
        .begin_next_operation()
        .context("Failed to begin next payload blob entry")?
    {
        let name = payload_writer.partition().unwrap().partition_name.clone();
        let operation = payload_writer.operation().unwrap();

        let Some(data_length) = operation.data_length else {
            // Otherwise, this is a ZERO/DISCARD operation.
            continue;
        };

        let pi = payload_writer.partition_index().unwrap();
        let oi = payload_writer.operation_index().unwrap();
        let orig_partition = &header.manifest.partitions[pi];
        let orig_operation = &orig_partition.operations[oi];
        let data_offset = orig_operation
            .data_offset
            .ok_or_else(|| anyhow!("Missing data_offset in partition #{pi} operation #{oi}"))?;

        // Directly copy blobs from the original payload.
        let data_offset = data_offset
            .checked_add(header.blob_offset)
            .ok_or_else(|| anyhow!("data_offset overflow in partition #{pi} operation #{oi}"))?;

        reader
            .seek(SeekFrom::Start(data_offset))
            .with_context(|| format!("Failed to seek original payload to {data_offset}"))?;

        stream::copy_n(&mut reader, &mut payload_writer, data_length, cancel_signal)
            .with_context(|| format!("Failed to copy from original payload: {name}"))?;
    }

    let (_, header, properties) = payload_writer
        .finish()
        .context("Failed to finalize payload")?;

    // Display the header information now that it has been finalized.
    display_header(payload_cli.quiet, &header);

    // Optionally, write payload_properties.txt.
    if let Some(path) = &cli.output_properties {
        fs::write(path, properties)
            .with_context(|| format!("Failed to write payload properties: {path:?}"))?;
    }

    Ok(())
}

fn info_subcommand(payload_cli: &PayloadCli, cli: &InfoCli) -> Result<()> {
    let (_, header) = open_reader(&cli.input)?;

    display_header(payload_cli.quiet, &header);

    Ok(())
}

pub fn payload_main(cli: &PayloadCli, cancel_signal: &AtomicBool) -> Result<()> {
    match &cli.command {
        PayloadCommand::Unpack(c) => unpack_subcommand(cli, c, cancel_signal),
        PayloadCommand::Pack(c) => pack_subcommand(cli, c, cancel_signal),
        PayloadCommand::Repack(c) => repack_subcommand(cli, c, cancel_signal),
        PayloadCommand::Info(c) => info_subcommand(cli, c),
    }
}

#[derive(Debug, Args)]
#[arg(group("pass"))]
struct KeyGroup {
    /// Path to signing key.
    ///
    /// This should normally be a private key. However, if --signing-helper is
    /// used, then it should be a public key instead.
    #[arg(short, long, value_name = "FILE")]
    key: PathBuf,

    /// Environment variable containing private key passphrase.
    #[arg(long, value_name = "ENV_VAR", group = "pass")]
    pass_env_var: Option<OsString>,

    /// File containing private key passphrase.
    #[arg(long, value_name = "FILE", group = "pass")]
    pass_file: Option<PathBuf>,

    /// External program for signing.
    ///
    /// If this option is specified, then --key must refer to a public key. The
    /// program will be invoked as:
    ///
    /// <program> <algo> <public key> [file <pass file>|env <pass env>]
    #[arg(long, value_name = "PROGRAM")]
    signing_helper: Option<PathBuf>,

    /// Preferred signing method.
    ///
    /// Defaults to deterministic signatures. If the non-deterministic mode is
    /// selected, but is not supported for a signing operation, then it will
    /// fall back to deterministic signatures.
    ///
    /// For RSA, non-deterministic signatures are never supported because
    /// Android uses the PKCS#1 v1.5 scheme.
    ///
    /// For ML-DSA, non-deterministic signatures use the hedged variant. This
    /// can help reduce the impact of broken RNGs and side channel attacks at
    /// the expense of the output no longer being byte-for-byte reproducible.
    #[arg(
        long,
        value_name = "METHOD",
        default = "deterministic",
        conflicts("--signing-helper")
    )]
    signing_method: SigningMethod,
}

/// Unpack a payload binary.
///
/// Each partition is extracted to `<partition name>.img` in the output images
/// directory. The payload header metadata is written to the info TOML file.
///
/// If any partition names are unsafe to use in a path, the extraction process
/// will fail and exit.
#[derive(Debug, Args)]
struct UnpackCli {
    /// Path to input payload binary.
    #[arg(short, long, value_name = "FILE")]
    input: PathBuf,

    /// Path to output info TOML.
    #[arg(long, value_name = "FILE", default = "payload.toml")]
    output_info: PathBuf,

    /// Path to output images directory.
    #[arg(long, value_name = "DIR", default = "payload_images")]
    output_images: PathBuf,

    /// Do not output images.
    #[arg(long, conflicts("--output-images", "--skeleton"))]
    no_output_images: bool,

    /// Only create empty sparse files for output images.
    #[arg(long)]
    skeleton: bool,
}

/// Pack a payload binary.
///
/// The new payload binary will *only* contain images listed in the info TOML
/// file. Extra images in the input images directory that aren't listed will be
/// silently ignored. Images are added to the payload in the order that they are
/// listed in the info TOML file.
#[derive(Debug, Args)]
struct PackCli {
    /// Path to output payload binary.
    #[arg(short, long, value_name = "FILE")]
    output: PathBuf,

    /// Path to output payload properties file.
    #[arg(short = 'O', long, value_name = "FILE")]
    output_properties: Option<PathBuf>,

    /// Path to input info TOML.
    #[arg(long, value_name = "FILE", default = "payload.toml")]
    input_info: PathBuf,

    /// Path to input images directory.
    #[arg(long, value_name = "DIR", default = "payload_images")]
    input_images: PathBuf,

    /// Compression algorithm to use for payload install operations.
    ///
    /// This defaults to xz, which is the most compatible. zstd is also
    /// supported, but requires the device to already be running at least
    /// Android 17 for the OTA to install correctly.
    #[arg(long, value_name = "ALGO", default = "xz")]
    op_algo: InstallOperationAlgo,

    #[arg(flatten)]
    key: KeyGroup,
}

/// Repack a payload binary.
///
/// This command is equivalent to running `unpack` and `pack`, except without
/// storing the unpacked data to disk nor recompressing the partition images.
#[derive(Debug, Args)]
struct RepackCli {
    /// Path to input payload binary.
    #[arg(short, long, value_name = "FILE")]
    input: PathBuf,

    /// Path to output payload binary.
    #[arg(short, long, value_name = "FILE")]
    output: PathBuf,

    /// Path to output payload properties file.
    #[arg(short = 'O', long, value_name = "FILE")]
    output_properties: Option<PathBuf>,

    #[arg(flatten)]
    key: KeyGroup,
}

/// Display payload information.
#[derive(Debug, Args)]
struct InfoCli {
    /// Path to input payload binary.
    #[arg(short, long, value_name = "FILE")]
    input: PathBuf,
}

#[derive(Debug, Subcommand)]
enum PayloadCommand {
    Unpack(UnpackCli),
    Pack(PackCli),
    Repack(RepackCli),
    Info(InfoCli),
}

/// Pack, unpack, and inspect OTA payloads.
#[derive(Debug, Args)]
pub struct PayloadCli {
    #[arg(subcommand)]
    command: PayloadCommand,

    /// Don't print payload header information.
    #[arg(short, long, global)]
    quiet: bool,
}
