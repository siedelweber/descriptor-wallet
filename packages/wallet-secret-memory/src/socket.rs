//! Concrete, direction-specific std socket loans for protected transfer.
//! (´schema:wdguide:memory-sockets´)
//!
//! The marker traits are sealed, and only the four named borrow constructors
//! can create std halves. (´verif:wdguide:memory-transfer´)
//! ```compile_fail,E0277
//! use wallet_secret_memory::socket::SocketWriteHalf;
//! struct Foreign;
//! impl SocketWriteHalf for Foreign {}
//! ```
//! ```compile_fail,E0277
//! use wallet_secret_memory::socket::SocketReadHalf;
//! struct Foreign;
//! impl SocketReadHalf for Foreign {}
//! ```
//! ```compile_fail,E0451
//! use std::net::TcpStream;
//! use wallet_secret_memory::socket::StdTcpWriteHalf;
//! fn forge<'a>(stream: &'a mut TcpStream) -> StdTcpWriteHalf<'a> { StdTcpWriteHalf { stream } }
//! ```
//! ```compile_fail,E0451
//! use std::net::TcpStream;
//! use wallet_secret_memory::socket::StdTcpReadHalf;
//! fn forge<'a>(stream: &'a mut TcpStream) -> StdTcpReadHalf<'a> { StdTcpReadHalf { stream } }
//! ```
//! ```compile_fail,E0451
//! use std::os::unix::net::UnixStream;
//! use wallet_secret_memory::socket::StdUnixWriteHalf;
//! fn forge<'a>(stream: &'a mut UnixStream) -> StdUnixWriteHalf<'a> { StdUnixWriteHalf { stream } }
//! ```
//! ```compile_fail,E0451
//! use std::os::unix::net::UnixStream;
//! use wallet_secret_memory::socket::StdUnixReadHalf;
//! fn forge<'a>(stream: &'a mut UnixStream) -> StdUnixReadHalf<'a> { StdUnixReadHalf { stream } }
//! ```

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;

pub(crate) mod sealed {
    use std::io;

    pub trait WriteHalf {
        fn write_once(&mut self, bytes: &[u8]) -> io::Result<usize>;
    }

    pub trait ReadHalf {
        fn read_once(&mut self, bytes: &mut [u8]) -> io::Result<usize>;
    }
}

/// A sealed concrete write direction with no public byte operation.
pub trait SocketWriteHalf: sealed::WriteHalf {}

/// A sealed concrete read direction with no public byte operation.
pub trait SocketReadHalf: sealed::ReadHalf {}

/// An exclusive borrowed TCP write direction.
pub struct StdTcpWriteHalf<'a> {
    stream: &'a mut TcpStream,
}

impl<'a> StdTcpWriteHalf<'a> {
    pub fn new(stream: &'a mut TcpStream) -> Self {
        Self { stream }
    }
}

impl sealed::WriteHalf for StdTcpWriteHalf<'_> {
    fn write_once(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.write(bytes)
    }
}

impl SocketWriteHalf for StdTcpWriteHalf<'_> {}

/// An exclusive borrowed TCP read direction.
pub struct StdTcpReadHalf<'a> {
    stream: &'a mut TcpStream,
}

impl<'a> StdTcpReadHalf<'a> {
    pub fn new(stream: &'a mut TcpStream) -> Self {
        Self { stream }
    }
}

impl sealed::ReadHalf for StdTcpReadHalf<'_> {
    fn read_once(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream.read(bytes)
    }
}

impl SocketReadHalf for StdTcpReadHalf<'_> {}

/// An exclusive borrowed Unix write direction.
pub struct StdUnixWriteHalf<'a> {
    stream: &'a mut UnixStream,
}

impl<'a> StdUnixWriteHalf<'a> {
    pub fn new(stream: &'a mut UnixStream) -> Self {
        Self { stream }
    }
}

impl sealed::WriteHalf for StdUnixWriteHalf<'_> {
    fn write_once(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.write(bytes)
    }
}

impl SocketWriteHalf for StdUnixWriteHalf<'_> {}

/// An exclusive borrowed Unix read direction.
pub struct StdUnixReadHalf<'a> {
    stream: &'a mut UnixStream,
}

impl<'a> StdUnixReadHalf<'a> {
    pub fn new(stream: &'a mut UnixStream) -> Self {
        Self { stream }
    }
}

impl sealed::ReadHalf for StdUnixReadHalf<'_> {
    fn read_once(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream.read(bytes)
    }
}

impl SocketReadHalf for StdUnixReadHalf<'_> {}
