//! The runner's process, spawned from the built binary.

use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use loopback_ports::Kind;

/// How long the process has to listen, or to refuse its boot.
const BOOT: Duration = Duration::from_secs(5);

/// A loopback address free for the process to listen on.
pub fn free_address() -> SocketAddr {
    loopback_ports::free_addresses(&[Kind::Tcp]).expect("a free loopback port")[0]
}

/// The runner's process, killed when dropped.
pub struct Runner(Child);

impl Runner {
    /// The process started with `LIMITER_LISTEN` stating `listen`.
    pub fn spawn(listen: &str) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_call-limiter-runner"))
            .env("LIMITER_LISTEN", listen)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self(child)
    }

    /// The process started on `addr`, once it accepts there.
    pub fn listening(addr: SocketAddr) -> Self {
        let runner = Self::spawn(&addr.to_string());
        let up_by = Instant::now() + BOOT;
        while TcpStream::connect(addr).is_err() {
            assert!(Instant::now() < up_by, "the runner never listened on {addr}");
            std::thread::sleep(Duration::from_millis(5));
        }
        runner
    }

    /// Sends the process a SIGTERM.
    pub fn terminate(&self) {
        let killed = Command::new("kill").args(["-TERM", &self.0.id().to_string()]).status();
        assert!(killed.unwrap().success());
    }

    /// The status the process exits with; a panic once it ran `bound` more.
    pub fn exit_within(&mut self, bound: Duration) -> ExitStatus {
        let since = Instant::now();
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(since.elapsed() <= bound, "the runner still runs after {bound:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// The status of a process that does not serve.
    pub fn refused(&mut self) -> ExitStatus {
        self.exit_within(BOOT)
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
