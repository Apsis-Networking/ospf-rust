//! Runtime syscall allowlist. Namespace entry and privilege changes precede installation.
use anyhow::Result;
use nix::libc;
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};

macro_rules! allow {
    ($( $(#[$attr:meta])* $name:ident),+ $(,)?) => {[$( $(#[$attr])* i64::from(libc::$name)),+]};
}

fn policy() -> Result<BpfProgram> {
    let calls = allow!(
        SYS_read,
        SYS_write,
        SYS_readv,
        SYS_writev,
        SYS_close,
        SYS_fcntl,
        SYS_ioctl,
        SYS_epoll_create1,
        SYS_epoll_ctl,
        SYS_epoll_pwait,
        SYS_epoll_pwait2,
        SYS_eventfd2,
        SYS_socket,
        SYS_bind,
        SYS_getsockname,
        SYS_getpeername,
        SYS_setsockopt,
        SYS_getsockopt,
        SYS_sendto,
        SYS_sendmsg,
        SYS_recvfrom,
        SYS_recvmsg,
        SYS_accept4,
        SYS_shutdown,
        SYS_openat,
        SYS_newfstatat,
        SYS_fstat,
        SYS_statx,
        SYS_lseek,
        SYS_fsync,
        SYS_flock,
        SYS_ftruncate,
        SYS_unlinkat,
        SYS_readlinkat,
        SYS_getdents64,
        SYS_pread64,
        SYS_pwrite64,
        SYS_mmap,
        SYS_munmap,
        SYS_brk,
        SYS_madvise,
        SYS_mprotect,
        SYS_mremap,
        SYS_futex,
        SYS_clock_gettime,
        SYS_clock_nanosleep,
        SYS_nanosleep,
        SYS_sched_yield,
        SYS_getpid,
        SYS_gettid,
        SYS_getuid,
        SYS_geteuid,
        SYS_getgid,
        SYS_getegid,
        SYS_getrandom,
        SYS_rt_sigaction,
        SYS_rt_sigprocmask,
        SYS_rt_sigreturn,
        SYS_sigaltstack,
        SYS_exit,
        SYS_exit_group,
        SYS_restart_syscall,
        SYS_ppoll,
        SYS_tgkill,
        #[cfg(target_arch = "x86_64")]
        SYS_epoll_wait,
        #[cfg(target_arch = "x86_64")]
        SYS_unlink,
        #[cfg(target_arch = "x86_64")]
        SYS_poll,
        #[cfg(target_arch = "x86_64")]
        SYS_readlink,
    );
    let rules = calls.into_iter().map(|n| (n, vec![])).collect();
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Errno(1),
        SeccompAction::Allow,
        std::env::consts::ARCH.try_into()?,
    )?;
    Ok(filter.try_into()?)
}

pub(super) fn install() -> Result<()> {
    seccompiler::apply_filter_all_threads(&policy()?)?;
    Ok(())
}
