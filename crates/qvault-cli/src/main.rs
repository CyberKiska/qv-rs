#![forbid(unsafe_code)]

mod cli;

fn main() {
    finish(cli::main())
}

fn finish(result: anyhow::Result<()>) -> ! {
    if let Err(error) = result {
        cli::emit_error(&error);
        std::process::exit(cli::exit_code(&error));
    }
    std::process::exit(0)
}
