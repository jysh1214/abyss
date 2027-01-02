//! abyss-gdb: driving GDB through its machine interface.
//!
//! * [`mi`]: the MI protocol and a synchronous `Gdb` handle.
//! * [`run`]: run a program to completion and record crashes, sanitizer reports and probes.
//! * [`sanitizer`]: parse ASan / UBSan / TSan reports into findings.
//! * [`serve`]: the schedule of a long-running program: ready, used, asked to stop.
//! * [`session`]: a long-lived debug session answering one command per request.
//! * [`syscall`]: system calls as a kind of probe: arguments, results, error names.

pub mod mi;
pub mod run;
pub mod sanitizer;
pub mod serve;
pub mod session;
pub mod syscall;

pub use mi::{Frame, Gdb, Stop};
pub use run::{record_run, sample_run, Launcher, ProbeSpec, RunOutcome, RunRequest, SampledRun};
pub use serve::{Serve, Served};
