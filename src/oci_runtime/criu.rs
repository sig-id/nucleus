//! Client for CRIU's RPC service, `criu swrk`.
//!
//! The command line of CRIU cannot run hooks while it restores namespaces or
//! hand over a terminal, so engines' runtimes use this protocol: one protobuf
//! message per packet on a socket. Only a few dozen flat fields are needed,
//! which the encoder and decoder below cover. Field numbers are those of
//! CRIU's `images/rpc.proto`.

use crate::error::{NucleusError, Result};
use nix::sys::socket::{
    recvmsg, socketpair, AddressFamily, ControlMessageOwned, MsgFlags, SockFlag, SockType,
};
use std::io::IoSliceMut;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

fn err(message: impl Into<String>) -> NucleusError {
    NucleusError::CheckpointError(message.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    Dump = 1,
    Restore = 2,
    PreDump = 4,
    Notify = 6,
}

/// A protobuf message under construction.
#[derive(Default, Debug, Clone)]
pub struct Message(Vec<u8>);

impl Message {
    fn varint(&mut self, mut value: u64) {
        while value >= 0x80 {
            self.0.push(value as u8 | 0x80);
            value >>= 7;
        }
        self.0.push(value as u8);
    }

    pub fn number(&mut self, field: u32, value: i64) -> &mut Self {
        self.varint(u64::from(field) << 3);
        // Negative int32 values are sign-extended to 64 bits.
        self.varint(value as u64);
        self
    }

    pub fn flag(&mut self, field: u32, value: bool) -> &mut Self {
        self.number(field, value.into())
    }

    fn bytes(&mut self, field: u32, value: &[u8]) -> &mut Self {
        self.varint(u64::from(field) << 3 | 2);
        self.varint(value.len() as u64);
        self.0.extend_from_slice(value);
        self
    }

    pub fn message(&mut self, field: u32, value: &Message) -> &mut Self {
        self.bytes(field, &value.0)
    }

    pub fn text(&mut self, field: u32, value: &str) -> &mut Self {
        self.bytes(field, value.as_bytes())
    }

    /// Nested message of two strings, CRIU's form for key-value pairs.
    pub fn pair(&mut self, field: u32, key: &str, value: &str) -> &mut Self {
        let mut pair = Message::default();
        pair.text(1, key).text(2, value);
        self.bytes(field, &pair.0)
    }

    /// Nested message naming a descriptor CRIU inherited from us.
    pub fn inherited(&mut self, key: &str, fd: i32) -> &mut Self {
        let mut entry = Message::default();
        entry.text(1, key).number(2, fd.into());
        self.bytes(27, &entry.0)
    }
}

/// A field's number and value; nested messages stay encoded.
#[derive(Debug, PartialEq)]
enum Field<'a> {
    Number(u32, u64),
    Bytes(u32, &'a [u8]),
}

fn read_varint(data: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (byte, rest) = data.split_first()?;
        *data = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn read_field<'a>(data: &mut &'a [u8]) -> Option<Field<'a>> {
    let key = read_varint(data)?;
    let number = u32::try_from(key >> 3).ok()?;
    let length = match key & 7 {
        0 => return Some(Field::Number(number, read_varint(data)?)),
        1 => 8,
        2 => usize::try_from(read_varint(data)?).ok()?,
        5 => 4,
        _ => return None,
    };
    let (value, rest) = data.split_at_checked(length)?;
    *data = rest;
    Some(Field::Bytes(number, value))
}

fn fields(mut data: &[u8]) -> Result<Vec<Field<'_>>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        out.push(read_field(&mut data).ok_or_else(|| err("invalid reply from CRIU"))?);
    }
    Ok(out)
}

#[derive(Debug, Default, PartialEq)]
struct Reply {
    kind: u64,
    success: bool,
    errno: i32,
    message: String,
    /// Name of the point reached, and the restored init's PID from there on.
    script: String,
    pid: i32,
}

impl Reply {
    fn parse(data: &[u8]) -> Result<Self> {
        let mut reply = Self::default();
        for field in fields(data)? {
            match field {
                Field::Number(1, kind) => reply.kind = kind,
                Field::Number(2, success) => reply.success = success != 0,
                Field::Number(7, errno) => reply.errno = errno as i32,
                Field::Bytes(9, text) => reply.message = String::from_utf8_lossy(text).into(),
                Field::Bytes(4, restored) => {
                    for field in fields(restored)? {
                        if let Field::Number(1, pid) = field {
                            reply.pid = pid as i32;
                        }
                    }
                }
                Field::Bytes(5, notification) => {
                    for field in fields(notification)? {
                        match field {
                            Field::Bytes(1, name) => {
                                reply.script = String::from_utf8_lossy(name).into();
                            }
                            Field::Number(2, pid) => reply.pid = pid as i32,
                            _ => (),
                        }
                    }
                }
                _ => (),
            }
        }
        Ok(reply)
    }
}

/// What CRIU reports on its way.
pub struct Notification<'a> {
    pub name: &'a str,
    pub pid: i32,
    pub fd: Option<OwnedFd>,
}

/// One running CRIU process, which serves a single request.
pub struct Service {
    process: Child,
    socket: OwnedFd,
}

impl Service {
    /// Start CRIU with our stdio, which restored processes inherit from it,
    /// and with `extra` as descriptors 4 and up.
    pub fn start(extra: &[OwnedFd]) -> Result<Self> {
        let (ours, theirs) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )?;
        // Clear of the numbers they are moved to, so none is overwritten.
        let first_free = 4 + extra.len() as i32;
        let sources = [&theirs]
            .into_iter()
            .chain(extra)
            .map(|fd| {
                // SAFETY: duplicates a live descriptor onto an unused number.
                let copy =
                    unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, first_free) };
                let copy = nix::errno::Errno::result(copy)?;
                // SAFETY: the call above returned a new descriptor.
                Ok(unsafe { OwnedFd::from_raw_fd(copy) })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut command = Command::new("criu");
        command
            .args(["swrk", "3"])
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        // SAFETY: dup2 is async-signal-safe and clears close-on-exec.
        unsafe {
            command.pre_exec(move || {
                for (fd, target) in sources.iter().zip(3..) {
                    if libc::dup2(fd.as_raw_fd(), target) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let process = command
            .spawn()
            .map_err(|e| err(format!("cannot run criu, which checkpoints need: {e}")))?;
        Ok(Self {
            process,
            socket: ours,
        })
    }

    pub fn pid(&self) -> i32 {
        self.process.id() as i32
    }

    fn send(&self, message: &Message) -> Result<()> {
        nix::unistd::write(&self.socket, &message.0)?;
        Ok(())
    }

    fn receive(&self) -> Result<(Reply, Option<OwnedFd>)> {
        let mut buffer = [0; 16384];
        let mut control = nix::cmsg_space!([i32; 1]);
        let mut parts = [IoSliceMut::new(&mut buffer)];
        let received = recvmsg::<()>(
            self.socket.as_raw_fd(),
            &mut parts,
            Some(&mut control),
            MsgFlags::MSG_CMSG_CLOEXEC,
        )?;
        let mut fd = None;
        for message in received.cmsgs().map_err(|e| err(e.to_string()))? {
            if let ControlMessageOwned::ScmRights(fds) = message {
                // SAFETY: the kernel just installed these for this process.
                fd = fds
                    .into_iter()
                    .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
                    .next();
            }
        }
        let length = received.bytes;
        if length == 0 {
            return Err(err("CRIU died"));
        }
        Ok((Reply::parse(&buffer[..length])?, fd))
    }

    /// Run the request to its end. Returns the PID of a restored init.
    pub fn run(
        mut self,
        request: Request,
        options: &Message,
        mut notify: impl FnMut(Notification) -> Result<()>,
    ) -> Result<i32> {
        let mut message = Message::default();
        message.number(1, request as i64).bytes(2, &options.0);
        self.send(&message)?;
        let pid = loop {
            let (reply, fd) = self.receive()?;
            if !reply.success {
                let mut text = format!("CRIU failed with error {}", reply.errno);
                if !reply.message.is_empty() {
                    text = format!("{text}: {}", reply.message);
                }
                return Err(err(text));
            }
            if reply.kind != Request::Notify as u64 {
                break reply.pid;
            }
            notify(Notification {
                name: &reply.script,
                pid: reply.pid,
                fd,
            })?;
            let mut answer = Message::default();
            answer.number(1, Request::Notify as i64).flag(3, true);
            self.send(&answer)?;
        };
        // Tells CRIU that no request follows. After a pre-dump it would wait
        // for one and reports its absence as a failure.
        nix::sys::socket::shutdown(self.socket.as_raw_fd(), nix::sys::socket::Shutdown::Write)?;
        let status = self.process.wait()?;
        if !status.success() && request != Request::PreDump {
            return Err(err(format!("CRIU failed: {status}")));
        }
        Ok(pid)
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Ok(None) = self.process.try_wait() {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_have_the_protobuf_encoding() {
        let mut message = Message::default();
        message.number(1, 150).number(2, -1).text(3, "hi");
        let mut expected = vec![0x08, 0x96, 0x01, 0x10];
        expected.extend([0xff; 9]);
        expected.extend([0x01, 0x1a, 2, b'h', b'i']);
        assert_eq!(message.0, expected);
        assert_eq!(
            fields(&message.0).unwrap(),
            [
                Field::Number(1, 150),
                Field::Number(2, u64::MAX),
                Field::Bytes(3, b"hi")
            ]
        );
        for length in [1, 2, 15] {
            assert!(fields(&message.0[..length]).is_err(), "{length}");
        }
    }

    #[test]
    fn replies_carry_results_notifications_and_errors() {
        let mut notification = Message::default();
        notification.text(1, "setup-namespaces").number(2, 77);
        let mut message = Message::default();
        message.number(1, 6).flag(2, true).bytes(5, &notification.0);
        let reply = Reply::parse(&message.0).unwrap();
        assert!(reply.success);
        assert_eq!((reply.script.as_str(), reply.pid), ("setup-namespaces", 77));

        let mut message = Message::default();
        message
            .number(1, 1)
            .flag(2, false)
            .number(7, 52)
            .text(9, "no");
        let reply = Reply::parse(&message.0).unwrap();
        assert_eq!((reply.success, reply.errno), (false, 52));
        assert_eq!(reply.message, "no");
    }
}
