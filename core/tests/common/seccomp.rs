//! Lets the kernel answer some calls of this process differently: a file system without locks, or a
//! stop at one exact step. Only for a process that a test started for this.

#[allow(dead_code)] // each test that has this file uses its part
pub enum Answer {
    /// The call does nothing and gives this error; 0 means that it says it worked.
    Error(i32),
    /// The process ends here, as with SIGKILL. The call is not made.
    Kill,
}

/// `argument`: only when this one of the call's arguments has this value.
pub struct Rule {
    pub call: libc::c_long,
    pub argument: Option<(u32, u32)>,
    pub answer: Answer,
}

pub fn install(rules: &[Rule]) {
    let step = |code: u32, jt: u8, jf: u8, k: u32| libc::sock_filter {
        code: u16::try_from(code).expect("fits"),
        jt,
        jf,
        k,
    };
    let load = |at: u32| step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, at);
    let unless = |k: u32, skip: u8| step(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, skip, k);
    let answer = |k: u32| step(libc::BPF_RET | libc::BPF_K, 0, 0, k);
    let mut filter = vec![];
    for r in rules {
        let then = answer(match r.answer {
            Answer::Error(e) => libc::SECCOMP_RET_ERRNO | u32::try_from(e).expect("fits"),
            Answer::Kill => libc::SECCOMP_RET_KILL_PROCESS,
        });
        let call = u32::try_from(r.call).expect("fits");
        // The number is at 0, the arguments are 64 bits each from 16 on, on little-endian computers.
        filter.push(load(0));
        if let Some((n, value)) = r.argument {
            filter.extend([unless(call, 3), load(16 + 8 * n), unless(value, 1), then]);
        } else {
            filter.extend([unless(call, 1), then]);
        }
    }
    filter.push(answer(libc::SECCOMP_RET_ALLOW));
    let program = libc::sock_fprog {
        len: u16::try_from(filter.len()).expect("fits"),
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: plain calls; the program lives until they return.
    let done = unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
            && libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                libc::SECCOMP_FILTER_FLAG_TSYNC,
                &raw const program,
            ) == 0
    };
    assert!(done, "{}", std::io::Error::last_os_error());
}
