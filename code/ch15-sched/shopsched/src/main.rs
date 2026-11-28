// Loads shopsched, a sched_ext scheduler that runs the batch cgroup only
// when nothing else wants a CPU, and keeps it loaded until Ctrl-C.
// Usage: shopsched [BATCH_CGROUP_DIR] [--stall] [--no-preempt]
//                  [--shop-slice-ms N]
use anyhow::Context;
use libbpf_rs::btf::{types, Btf};
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use std::ffi::OsStr;
use std::mem::MaybeUninit;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{fs, thread, time::Duration};

mod shopsched {
    include!(concat!(env!("OUT_DIR"), "/shopsched.skel.rs"));
}

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn on_sigint(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let stall = args.iter().any(|a| a == "--stall");
    let no_preempt = args.iter().any(|a| a == "--no-preempt");
    let pos = args.iter().position(|a| a == "--shop-slice-ms");
    let slice_ms: Option<u64> =
        pos.and_then(|i| args.get(i + 1)).and_then(|s| s.parse().ok());
    let dir = args.iter().find(|a| a.starts_with('/'));
    let dir = dir.map_or("/sys/fs/cgroup/batch.slice", |s| s.as_str());
    // On cgroup v2 a cgroup's id is the inode number of its directory.
    let cgid = fs::metadata(dir)?.ino();

    let mut storage = MaybeUninit::uninit();
    let builder = shopsched::ShopschedSkelBuilder::default();
    let mut open = builder.open(&mut storage)?;
    let rodata = open.maps.rodata_data.as_deref_mut().unwrap();
    rodata.batch_cgid = cgid;
    rodata.stall_batch = stall;
    // The scx headers read some kernel constants from variables, which the
    // loader must fill in from the running kernel's BTF (section 15.9).
    let btf = Btf::from_vmlinux()?;
    rodata.__SCX_SLICE_DFL =
        kernel_enum(&btf, "scx_public_consts", "SCX_SLICE_DFL")?;
    rodata.__SCX_KICK_PREEMPT =
        kernel_enum(&btf, "scx_kick_flags", "SCX_KICK_PREEMPT")?;
    rodata.no_preempt = no_preempt;
    if let Some(ms) = slice_ms {
        rodata.shop_slice = ms * 1_000_000;
    }
    let mut skel = open.load()?; // the verifier checks every callback
    let link = skel.maps.shop_ops.attach_struct_ops()?;
    println!("attached: batch cgroup {dir} (id {cgid}), stall {stall}");
    let slice_ms = rodata_slice_ms(&skel);
    println!("preempt {}, shop slice {slice_ms} ms", !no_preempt);
    println!("state {}, ops {}", sysfs("state"), sysfs("root/ops"));
    let handler = on_sigint as *const () as libc::sighandler_t;
    unsafe { libc::signal(libc::SIGINT, handler) };

    while !STOP.load(Ordering::SeqCst) && sysfs("state") == "enabled" {
        thread::sleep(Duration::from_millis(200));
    }
    let bss = skel.maps.bss_data.as_deref().unwrap();
    println!(
        "enqueued: shop {}, batch {}; batch rescued {}, preempted {}",
        bss.nr_shop, bss.nr_batch, bss.nr_rescue, bss.nr_preempt
    );
    if !STOP.load(Ordering::SeqCst) {
        // The kernel threw us out: our exit callback saved its reason.
        let (why, msg) = (cstr(&bss.exit_reason), cstr(&bss.exit_msg));
        println!("ejected: {why}: {msg}");
    }
    drop(link); // closing the link unregisters the scheduler
    thread::sleep(Duration::from_millis(100));
    println!("after unload: state {}", sysfs("state"));
    Ok(())
}

fn rodata_slice_ms(skel: &shopsched::ShopschedSkel) -> u64 {
    let r = skel.maps.rodata_data.as_deref().unwrap();
    let ns = if r.shop_slice > 0 { r.shop_slice } else { r.__SCX_SLICE_DFL };
    ns / 1_000_000
}

// The value of enumerator NAME of enum TY in the kernel's BTF.
fn kernel_enum(btf: &Btf, ty: &str, name: &str) -> anyhow::Result<u64> {
    let want = Some(OsStr::new(name));
    if let Some(e) = btf.type_by_name::<types::Enum>(ty) {
        if let Some(m) = e.iter().find(|m| m.name == want) {
            return Ok(m.value as u64);
        }
    }
    let e = btf.type_by_name::<types::Enum64>(ty);
    let v = e.and_then(|e| e.iter().find(|m| m.name == want).map(|m| m.value));
    Ok(v.with_context(|| format!("{name} not in kernel BTF"))? as u64)
}

fn sysfs(name: &str) -> String {
    let path = format!("/sys/kernel/sched_ext/{name}");
    fs::read_to_string(path).map_or("-".into(), |s| s.trim().to_string())
}

fn cstr(b: &[i8]) -> String {
    let b: Vec<u8> =
        b.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&b).into_owned()
}
