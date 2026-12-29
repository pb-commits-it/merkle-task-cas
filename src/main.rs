#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let code = merkle_task_cas::cli::run_os_args(&args, &mut stdout, &mut stderr);
    ExitCode::from(code)
}
