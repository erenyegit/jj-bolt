use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = Vec::new();
    for a in env::args_os().skip(1) {
        match a.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                eprintln!("jj-bolt: error: non-UTF-8 command-line argument");
                return ExitCode::from(1);
            }
        }
    }
    match jj_bolt::cli::run_cli(&args) {
        Ok(c) => jj_bolt::exit_code_from_i32(c),
        Err(msg) => {
            eprintln!("jj-bolt: error: {msg}");
            ExitCode::from(1)
        }
    }
}
