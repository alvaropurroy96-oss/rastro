use clap::Parser;
use std::{num::NonZeroUsize, path::PathBuf};

/// Rastro - Analizador local de logs en modo simulación.
#[derive(Parser, Debug)]
#[command(version)]
pub struct Args {
    /// Archivo de log que se va a analizar.
    #[arg(short, long)]
    pub file: PathBuf,

    /// Reglas TOML. La ruta es relativa al directorio de trabajo.
    #[arg(short, long, default_value = "rules.toml")]
    pub rules: PathBuf,

    /// Sustituye el umbral de todas las reglas activas durante este análisis.
    #[arg(short, long)]
    pub umbral: Option<NonZeroUsize>,
}
