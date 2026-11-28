// Byte offsets of the kernel fields we read, written by gen-offsets.sh
// from this kernel's BTF. Rust has no CO-RE relocations yet, so a
// different kernel needs this file regenerated.
pub const FILE_F_MODE: usize = 4;
pub const FILE_F_FLAGS: usize = 40;
pub const FILE_F_PATH: usize = 64;
pub const TASK_STRUCT_TGID: usize = 2772;
pub const TASK_STRUCT_REAL_PARENT: usize = 2784;
pub const TASK_STRUCT_COMM: usize = 3312;
pub const TASK_STRUCT_CGROUPS: usize = 3952;
pub const CSS_SET_DFL_CGRP: usize = 136;
pub const CGROUP_KN: usize = 256;
pub const KERNFS_NODE_NAME: usize = 16;
