// SPDX-License-Identifier: Apache-2.0
//! Host tests for Ring-0 IPC `endpoint_gen` generation fencing (`#279`):
//! monotonic generation allocation, stale-generation message rejection after
//! `rebind_generation`, stale receive-queue draining, transfer preservation,
//! and backward-compatible normal IPC behavior.

#![forbid(unsafe_code)]

use rustic_kernel::ipc::{ALL, Broker, Error, READ, WRITE};

fn packet(correlation: u64, payload: u64) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[..2].copy_from_slice(&1u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    bytes[4..8].copy_from_slice(&8u32.to_le_bytes());
    bytes[8..16].copy_from_slice(&correlation.to_le_bytes());
    bytes[24..32].copy_from_slice(&payload.to_le_bytes());
    bytes
}

#[test]
fn connect_and_rebind_allocate_strictly_monotonic_generations_never_reused() {
    let mut broker = Broker::new();
    let (a1, b1) = broker.connect(1, 2).expect("connect 1");
    let gen1 = broker.endpoint_generation(1, a1).expect("a1 gen");
    assert_eq!(gen1, 1);
    assert_eq!(broker.endpoint_generation(2, b1), Some(gen1));
    assert_eq!(broker.endpoint_generation(2, a1), None);
    assert_eq!(broker.endpoint_generation(99, a1), None);

    let (a2, b2) = broker.connect(3, 4).expect("connect 2");
    let gen2 = broker.endpoint_generation(3, a2).expect("a2 gen");
    assert!(gen2 > gen1);
    assert_eq!(broker.endpoint_generation(4, b2), Some(gen2));

    let rebound_a1 = broker.rebind_generation(1, a1).expect("rebind a1");
    assert!(rebound_a1 > gen2);
    assert_eq!(broker.endpoint_generation(1, a1), Some(rebound_a1));
    assert_eq!(broker.endpoint_generation(2, b1), Some(gen1));

    let rebound_b1 = broker.rebind_generation(2, b1).expect("rebind b1");
    assert!(rebound_b1 > rebound_a1);
    assert_eq!(broker.endpoint_generation(2, b1), Some(rebound_b1));
    assert_eq!(broker.endpoint_generation(1, a1), Some(rebound_a1));

    broker.close_owner(1);
    broker.close_owner(2);
    broker.close_owner(3);
    broker.close_owner(4);
    assert_eq!(broker.counts(), (0, 0));
    assert_eq!(broker.endpoint_generation(1, a1), None);

    let (a3, b3) = broker.connect(1, 2).expect("reconnect");
    let gen_after_close = broker.endpoint_generation(1, a3).expect("a3 gen");
    assert!(gen_after_close > rebound_b1);
    assert_eq!(broker.endpoint_generation(2, b3), Some(gen_after_close));

    broker.close_owner(1);
    broker.close_owner(2);
    assert_eq!(broker.counts(), (0, 0));
}

#[test]
fn rebind_generation_fences_stale_senders_and_drains_stale_queued_messages() {
    let mut broker = Broker::new();
    let (client, service) = broker.connect(10, 20).expect("connect");
    let initial_gen = broker.endpoint_generation(10, client).expect("client gen");
    assert_eq!(broker.endpoint_generation(20, service), Some(initial_gen));

    // Queue messages in BOTH directions before rebind.
    broker
        .send_with_generation(10, client, initial_gen, &packet(100, 1))
        .expect("client -> service #1");
    broker
        .send_with_generation(10, client, initial_gen, &packet(101, 2))
        .expect("client -> service #2");
    broker
        .send_with_generation(20, service, initial_gen, &packet(200, 9))
        .expect("service -> client #1");

    // Service crashes and rebinds its endpoint to a fresh monotonic generation.
    let service_new_gen = broker
        .rebind_generation(20, service)
        .expect("rebind service");
    assert!(service_new_gen > initial_gen);
    assert_eq!(
        broker.endpoint_generation(20, service),
        Some(service_new_gen)
    );

    // All stale messages queued FOR the rebound service side were drained.
    assert_eq!(broker.peek(20, service), Err(Error::WouldBlock));

    // Late message from the prior service instance carrying `initial_gen` is fenced!
    assert_eq!(
        broker.send_with_generation(20, service, initial_gen, &packet(201, 99)),
        Err(Error::Denied)
    );
    // Fabricated future generation is also denied.
    assert_eq!(
        broker.send_with_generation(20, service, service_new_gen + 7, &packet(202, 99)),
        Err(Error::Denied)
    );

    // Client's receive queue still holds the pre-rebind message it had not yet consumed,
    // and now the new service instance can send with `service_new_gen`.
    broker
        .send_with_generation(20, service, service_new_gen, &packet(203, 42))
        .expect("new service instance send");

    let first = broker.peek(10, client).expect("client msg 1");
    assert_eq!(&first.encode()[8..16], &200u64.to_le_bytes());
    broker.consume(10, client).expect("consume 1");

    let second = broker.peek(10, client).expect("client msg 2");
    assert_eq!(&second.encode()[8..16], &203u64.to_le_bytes());
    assert_eq!(&second.encode()[24..32], &42u64.to_le_bytes());
    broker.consume(10, client).expect("consume 2");
    assert_eq!(broker.peek(10, client), Err(Error::WouldBlock));

    broker.close_owner(10);
    broker.close_owner(20);
    assert_eq!(broker.counts(), (0, 0));
}

#[test]
fn rebind_rejects_foreign_or_closed_handles_and_preserves_generation_across_transfer() {
    let mut broker = Broker::new();
    let (a, b) = broker.connect(1, 2).expect("connect");
    let g0 = broker.endpoint_generation(1, a).expect("gen");

    // Foreign owner cannot rebind `a`.
    assert_eq!(broker.rebind_generation(2, a), Err(Error::Handle));
    assert_eq!(broker.endpoint_generation(1, a), Some(g0));

    let g1 = broker.rebind_generation(1, a).expect("rebind a");
    assert_eq!(g1, g0 + 1);

    // Transfer `a` with full READ|WRITE rights preserves its rebound generation `g1`.
    let moved = broker.transfer(1, a, 3, READ | WRITE).expect("transfer rw");
    assert_eq!(broker.endpoint_generation(1, a), None);
    assert_eq!(broker.endpoint_generation(3, moved), Some(g1));
    assert_eq!(
        broker.send_with_generation(3, moved, g0, &packet(1, 1)),
        Err(Error::Denied)
    );
    broker
        .send_with_generation(3, moved, g1, &packet(2, 77))
        .expect("transferred handle sends with current generation");
    let msg = broker.peek(2, b).expect("peer received");
    assert_eq!(&msg.encode()[16..24], &3u64.to_le_bytes());
    assert_eq!(&msg.encode()[24..32], &77u64.to_le_bytes());
    broker.consume(2, b).expect("consume");

    // Transfer `b` with READ-only rights prevents `send_with_generation` even with valid gen.
    let b_gen = broker.endpoint_generation(2, b).expect("b gen");
    let b_ro = broker.transfer(2, b, 4, READ).expect("transfer ro");
    assert_eq!(broker.endpoint_generation(4, b_ro), Some(b_gen));
    assert_eq!(
        broker.send_with_generation(4, b_ro, b_gen, &packet(3, 1)),
        Err(Error::Denied)
    );

    broker.close(3, moved).expect("close moved");
    assert_eq!(broker.rebind_generation(3, moved), Err(Error::Handle));
    broker.close(4, b_ro).expect("close b_ro");
    assert_eq!(broker.counts(), (0, 0));
}

#[test]
fn normal_ipc_operations_remain_backward_compatible_before_and_after_rebind() {
    let mut broker = Broker::new();
    let (a, b) = broker.connect(7, 8).expect("connect");

    assert_eq!(broker.peer_of(7, a), Some(8));
    assert_eq!(broker.peer_of(8, b), Some(7));
    broker.check(7, a, ALL).expect("check all");

    broker.send(7, a, &packet(55, 1234)).expect("legacy send");
    let g_new = broker.rebind_generation(7, a).expect("rebind a");
    assert!(g_new > 1);

    // Peer `b` still receives the message sent to `b`, and legacy `send` still works on `a`.
    let m1 = broker.peek(8, b).expect("peek 1");
    assert_eq!(&m1.encode()[8..16], &55u64.to_le_bytes());
    broker.consume(8, b).expect("consume 1");

    broker
        .send(7, a, &packet(56, 5678))
        .expect("legacy send after rebind");
    let m2 = broker.peek(8, b).expect("peek 2");
    assert_eq!(&m2.encode()[8..16], &56u64.to_le_bytes());
    assert_eq!(&m2.encode()[24..32], &5678u64.to_le_bytes());
    broker.consume(8, b).expect("consume 2");

    assert_eq!(broker.peer_of(7, a), Some(8));
    broker.close_owner(7);
    assert_eq!(broker.peer_of(8, b), None);
    assert_eq!(broker.send(8, b, &packet(57, 0)), Err(Error::Closed));
    broker.close_owner(8);
    assert_eq!(broker.counts(), (0, 0));
}
