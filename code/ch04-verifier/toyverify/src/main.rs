// Give chapter 3's filter, and broken versions of it, to our toy verifier
// and to the kernel's, and print both verdicts side by side.
// Usage: toyverify            the table (kernel logs go to out/toy-NAME.txt)
//        toyverify --dump NAME print one variant's instructions
use sockfilter::{insn::Insn, sys};

mod variants;
mod verify;

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--dump") {
        let name = args.get(2).ok_or("--dump NAME")?;
        let (_, prog) = variants::all()
            .into_iter()
            .find(|(n, _)| n == name)
            .ok_or("no such variant")?;
        for (pc, i) in prog.iter().enumerate() {
            println!("{pc:>3}: {:02x?}", i.to_bytes());
        }
        return Ok(());
    }
    std::fs::create_dir_all("out").map_err(|e| e.to_string())?;
    println!("{:<16} {:<44} kernel", "program", "toy verifier");
    for (name, prog) in variants::all() {
        let toy = match verify::verify(&prog) {
            Ok(r) => format!("ok, {} insns", r.processed),
            Err(e) => format!("no: {e}"),
        };
        println!("{name:<16} {toy:<44} {}", kernel(name, &prog)?);
    }
    Ok(())
}

/// Load into the kernel as a socket filter; return its verdict in a line.
fn kernel(name: &str, prog: &[Insn]) -> Result<String, String> {
    let log_path = format!("out/toy-{name}.txt");
    let save =
        |log: &str| std::fs::write(&log_path, log).map_err(|e| e.to_string());
    match sys::load(prog, name) {
        Ok((fd, stats)) => {
            unsafe { libc::close(fd) };
            save(&stats)?;
            // "processed 41 insns (limit 1000000) max_states..." -> 41
            let n = stats.split_whitespace().nth(1).unwrap_or("?");
            Ok(format!("ok, {n} insns"))
        }
        Err(log) => {
            save(&log)?;
            let einval = log.contains("os error 22");
            let errno = if einval { "EINVAL" } else { "EACCES" };
            Ok(format!("no ({errno}): {}", reason(&log)))
        }
    }
}

/// The line of a verifier log that says why: the last one that is not an
/// instruction, a state dump or a statistic.
fn reason(log: &str) -> &str {
    if let Some(i) = log.find("infinite loop detected") {
        return log[i..].lines().next().unwrap_or("?");
    }
    let skip = ["processed", "cur state", "old state", ";", "BPF_PROG_LOAD"];
    log.lines()
        .rev()
        .filter(|l| !l.is_empty())
        .filter(|l| !l.starts_with(|c: char| c.is_ascii_digit()))
        .find(|l| !skip.iter().any(|s| l.starts_with(s)))
        .unwrap_or("?")
}
