// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use rustic_rcc::{RccArgs, RccBus, run_compile_job};
use rustic_sdk::{
    ipc::Endpoint,
    process,
    rbus::{CallRequest, CallResponse, RBusClient, RBusError},
    runtime,
    vmo::Vmo,
};

rustic_sdk::entry!(run);

struct GuestRccBus {
    client: RBusClient,
}

impl RccBus for GuestRccBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        self.client.call(req)
    }
}

fn write_console(msg: &str) {
    let _ = runtime::console_write(msg.as_bytes());
}

fn run(rbus_ep: u64, arg_vmo_handle: u64, arg_len: u64) -> u64 {
    if rbus_ep == 0 {
        write_console("rcc: missing RBus endpoint\n");
        return 1;
    }

    let raw_args = if arg_vmo_handle != 0 && arg_len > 0 {
        let vmo = Vmo::from_handle(arg_vmo_handle);
        let decoded = match vmo.map(false) {
            Ok(mapping) => {
                let slice = mapping.as_slice();
                let len = (arg_len as usize).min(slice.len());
                let res = core::str::from_utf8(&slice[..len])
                    .map(String::from)
                    .map_err(|_| "invalid UTF-8 args");
                let _ = mapping.unmap();
                res
            }
            Err(_) => Err("failed to map arg VMO"),
        };
        let _ = vmo.close();
        decoded
    } else {
        Err("usage: cc <source.c> [-o <output.elf>]")
    };

    let raw_args = match raw_args {
        Ok(s) => s,
        Err(msg) => {
            let _ = Endpoint::from_bootstrap(rbus_ep).close();
            write_console(msg);
            write_console("\n");
            return 2;
        }
    };

    let args = match RccArgs::parse(&raw_args) {
        Ok(a) => a,
        Err(msg) => {
            let _ = Endpoint::from_bootstrap(rbus_ep).close();
            write_console("rcc: ");
            write_console(msg);
            write_console("\n");
            return 2;
        }
    };

    let Ok(client) = RBusClient::connect(rbus_ep) else {
        write_console("rcc: RBus connect failed\n");
        return 3;
    };
    let mut bus = GuestRccBus { client };
    match run_compile_job(&mut bus, &args) {
        Ok(summary) => {
            write_console(&summary);
            0
        }
        Err(err) => {
            write_console(&err);
            write_console("\n");
            4
        }
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    process::exit(127)
}
