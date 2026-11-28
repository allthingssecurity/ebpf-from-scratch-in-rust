// Loads warden's LSM programs, fills the policy maps from a policy file and
// prints one line per event until the time is up.
// Usage: warden POLICY SECONDS
use anyhow::{bail, Context};
use aya::{
    maps::{lpm_trie::Key, Array, HashMap, LpmTrie, RingBuf},
    programs::Lsm,
    Btf, Ebpf,
};
use std::{
    collections::BTreeMap, fs, net::Ipv4Addr, os::unix::fs::MetadataExt,
    time::{Duration, Instant},
};
use warden_common::*;

type PathTrie<'a> = LpmTrie<&'a mut aya::maps::MapData, [u8; 1 + PATH_LEN], u32>;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        bail!("usage: warden POLICY SECONDS");
    }
    let policy = fs::read_to_string(&args[1]).context("policy file")?;
    let secs: u64 = args[2].parse()?;

    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/warden"
    )))?;
    let blocking = load_policy(&mut ebpf, &policy)?;

    let btf = Btf::from_sys_fs()?; // LSM programs attach by BTF id
    for hook in ["file_open", "socket_connect"] {
        let p: &mut Lsm = ebpf.program_mut(hook).unwrap().try_into()?;
        p.load(hook, &btf)?;
        p.attach()?;
    }
    println!("warden: watching for {secs} s");

    let mut events = RingBuf::try_from(ebpf.map_mut("EVENTS").unwrap())?;
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        while let Some(item) = events.next() {
            // The kernel half wrote exactly one Event per record.
            let ev: Event = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
            print_event(&ev, &blocking);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

// One rule per line:
//   scope NAME CGROUP_DIR block|report   allow-connect NAME IP:PORT
//   deny-exec NAME PATH                  allow-write NAME PATH
//   deny-open NAME PATH                  log-exec NAME
//   quiet-exec NAME PATH                 honeytoken PATH
//   allow-exec NAME PATH
// A PATH ending in '/' covers everything below that directory.
// Returns which profiles block (the others only report).
fn load_policy(ebpf: &mut Ebpf, text: &str) -> anyhow::Result<Vec<u32>> {
    let mut profiles: BTreeMap<String, (u32, u32)> = BTreeMap::new();
    let mut rules: Vec<(u32, String, u32)> = Vec::new();
    let mut connects: Vec<u64> = Vec::new();
    let mut scopes: Vec<(u64, u32)> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let w: Vec<&str> = line.split_whitespace().collect();
        if w[0] == "honeytoken" {
            rules.push((0, canonical(w[1])?, R_HONEYTOKEN));
            continue;
        }
        let next = profiles.len() as u32 + 1;
        let (id, flags) = profiles.entry(w[1].to_string()).or_insert((next, 0));
        match (w[0], w.get(2), w.get(3)) {
            ("scope", Some(dir), Some(mode)) => {
                // A cgroup's id is its directory's inode number.
                scopes.push((fs::metadata(dir).context("cgroup")?.ino(), *id));
                if *mode == "block" {
                    *flags |= P_BLOCK;
                }
            }
            ("log-exec", ..) => *flags |= P_LOG_EXEC,
            ("deny-exec", Some(p), _) => rules.push((*id, canonical(p)?, R_DENY_EXEC)),
            ("quiet-exec", Some(p), _) => rules.push((*id, canonical(p)?, R_QUIET)),
            ("allow-exec", Some(p), _) => {
                *flags |= P_EXECS_LISTED;
                rules.push((*id, canonical(p)?, R_ALLOW_EXEC));
            }
            ("deny-open", Some(p), _) => rules.push((*id, canonical(p)?, R_DENY_OPEN)),
            ("allow-write", Some(p), _) => {
                *flags |= P_WRITES_LISTED;
                rules.push((*id, canonical(p)?, R_ALLOW_WRITE));
            }
            ("allow-connect", Some(a), _) => {
                *flags |= P_CONNECTS_LISTED;
                let (ip, port) = a.rsplit_once(':').context("IP:PORT")?;
                let ip = u32::from(ip.parse::<Ipv4Addr>()?).to_be() as u64;
                connects.push((*id as u64) << 48 | ip << 16 | port.parse::<u64>()?);
            }
            _ => bail!("bad policy line: {line}"),
        }
    }

    let mut flag_map: Array<_, u32> = Array::try_from(ebpf.map_mut("FLAGS").unwrap())?;
    for (name, (id, flags)) in &profiles {
        flag_map.set(*id, flags, 0)?;
        println!("profile {id} {name}: flags {flags:#x}");
    }
    let mut scope_map: HashMap<_, u64, u32> =
        HashMap::try_from(ebpf.map_mut("SCOPES").unwrap())?;
    for (cg, id) in scopes {
        scope_map.insert(&cg, &id, 0)?;
    }
    let mut conn_map: HashMap<_, u64, u8> =
        HashMap::try_from(ebpf.map_mut("CONNECTS").unwrap())?;
    for k in connects {
        conn_map.insert(&k, &1, 0)?;
    }
    let mut trie: PathTrie = LpmTrie::try_from(ebpf.map_mut("RULES").unwrap())?;
    for (id, path, bits) in rules {
        let mut data = [0u8; 1 + PATH_LEN];
        data[0] = id as u8;
        data[1..1 + path.len()].copy_from_slice(path.as_bytes());
        // A file rule includes the NUL, so /etc/shadow does not also match
        // /etc/shadow-; a directory rule stops at its final '/'.
        let len = if path.ends_with('/') { path.len() } else { path.len() + 1 };
        trie.insert(&Key::new((1 + len as u32) * 8, data), &bits, 0)?;
    }
    Ok(profiles.values().filter(|p| p.1 & P_BLOCK != 0).map(|p| p.0).collect())
}

// The kernel reports resolved paths, so rules must be resolved too:
// /bin/sh is /usr/bin/dash on Ubuntu. Paths that don't exist yet are kept.
fn canonical(p: &str) -> anyhow::Result<String> {
    let dir = p.ends_with('/');
    let c = match fs::canonicalize(p) {
        Ok(c) => c.to_string_lossy().into_owned(),
        Err(_) => p.trim_end_matches('/').to_string(),
    };
    let c = if dir { c + "/" } else { c };
    if c.trim_end_matches('/') != p.trim_end_matches('/') {
        println!("rule {p} -> {c}");
    }
    if c.len() >= PATH_LEN {
        bail!("path too long: {p}");
    }
    Ok(c)
}

fn print_event(ev: &Event, blocking: &[u32]) {
    let verdict = match (ev.denied, blocking.contains(&ev.profile)) {
        (1, true) => "DENY",
        (1, false) => "WARN", // report mode: would have been denied
        _ => "ok",
    };
    let what = match ev.kind {
        EV_OPEN => "open",
        EV_WRITE => "write",
        EV_EXEC => "exec",
        EV_CONNECT => "connect",
        EV_HONEYTOKEN => "HONEYTOKEN",
        _ => "?",
    };
    let target = if ev.kind == EV_CONNECT {
        format!("{}:{}", Ipv4Addr::from(u32::from_be(ev.addr)), ev.port)
    } else {
        cstr(&ev.path)
    };
    let mut chain = Vec::new();
    for i in 0..DEPTH {
        if ev.pids[i] == 0 {
            break;
        }
        chain.push(format!("{}({})", cstr(&ev.comms[i]), ev.pids[i]));
    }
    println!("{verdict:<4} {what:<10} {target}\n     by {}", chain.join(" <- "));
    if ev.kind == EV_HONEYTOKEN {
        println!("     in {} ({})", cstr(&ev.unit), cgroup_path(ev.cgroup));
    }
}

// The cgroup's directory names the systemd unit (or session) the reader
// ran in. Found by its inode number; the walk is fine for an alert.
fn cgroup_path(id: u64) -> String {
    let mut dirs = vec![std::path::PathBuf::from("/sys/fs/cgroup")];
    while let Some(d) = dirs.pop() {
        if fs::metadata(&d).ok().map(|m| m.ino()) == Some(id) {
            return d.display().to_string().replace("/sys/fs/cgroup", "");
        }
        if let Ok(rd) = fs::read_dir(&d) {
            dirs.extend(rd.flatten().filter(|e| e.path().is_dir()).map(|e| e.path()));
        }
    }
    format!("cgroup {id} (gone)")
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}
