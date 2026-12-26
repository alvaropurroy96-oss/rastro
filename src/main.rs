mod alert;
mod cli;
mod config;
mod engine;
mod parser;
mod response;
mod timestamp;

use clap::Parser;
use cli::Args;
use std::{
    fs::{self, File},
    io::{self, BufReader},
    process::ExitCode,
};

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<(), String> {
    let source = fs::read_to_string(&args.rules)
        .map_err(|e| format!("no se pudo leer {}: {e}", args.rules.display()))?;
    let rules = config::parse_rules(&source, args.umbral)
        .map_err(|e| format!("{}: {e}", args.rules.display()))?;
    if rules.is_empty() {
        return Err("no hay reglas activas. No se ha analizado el archivo.".into());
    }

    let file = File::open(&args.file)
        .map_err(|e| format!("no se pudo abrir {}: {e}", args.file.display()))?;
    let scan = engine::analyze(BufReader::new(file), &rules)
        .map_err(|e| format!("no se pudo analizar {}: {e}", args.file.display()))?;
    if scan.skipped_lines > 0 {
        eprintln!(
            "[AVISO] Análisis parcial: {} línea(s) coincidentes sin fecha válida se omitieron en las reglas temporales.",
            scan.skipped_lines
        );
    } else if scan.alerts.is_empty() {
        if let [rule] = rules.as_slice() {
            println!(
                "[OK] No se detectaron IPs que alcanzaran el umbral ({}).",
                rule.threshold
            );
        } else {
            println!("[OK] Ninguna IP alcanzó el umbral de su regla.");
        }
    }
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    for alert in scan.alerts {
        response::simulate(&alert, &mut input, &mut output)
            .map_err(|e| format!("falló la interacción con la terminal: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
