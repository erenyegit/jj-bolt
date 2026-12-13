use std::env;
use std::ffi::OsString;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    jj_bolt::exit_code_from_i32(jj_bolt::shim::run_shim(&args))
}
