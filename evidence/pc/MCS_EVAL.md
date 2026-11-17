# seL4 Mixed-Criticality Systems (MCS) Real-Time Architecture Evaluation

## 1. Executive Summary

This document details the evaluation of seL4 Mixed-Criticality Systems (MCS) support for KashOS. seL4 with `KernelIsMCS=ON` provides hard real-time scheduling guarantees, budget enforcement, and temporal isolation across protection domains, eliminating denial-of-service and starvation attacks by malicious or misbehaving client domains.

## 2. Compilation Proof & Verification

The MCS kernel was compiled and verified under `build-sel4-eval-mcs/`:
- **Configuration Parameter**: `KernelIsMCS=ON`
- **Platform**: `pc99` (x86_64)
- **CMake Exit Code**: `0`
- **Ninja Exit Code**: `0`
- **Output Binary**: `build-sel4-eval-mcs/kernel.elf`
- **Binary Size**: `3,028,912` bytes
- **Header Definitions**: `CONFIG_KERNEL_MCS = 1`

## 3. Scheduling Architecture: seL4_SchedContext

Under standard seL4 (non-MCS), scheduling is strict priority-preemptive: the highest priority runnable thread runs until it blocks or yields. A rogue domain at priority 250 can starve lower-priority domains indefinitely.

Under `KernelIsMCS=ON`:
1. **First-Class Scheduling Context Objects (`seL4_SchedContext`)**:
   - CPU execution time is represented as a capability. A thread (`TCB`) cannot execute unless it is bound to a valid `seL4_SchedContext` capability.
   - Parameters:
     - `budget`: The maximum execution time in microseconds granted to the thread per period.
     - `period`: The replenishment interval in microseconds.
     - `badge`: A 64-bit identifier used to attribute budget consumption.

2. **Temporal Fault Handling**:
   - When a thread exhausts its allocated `budget` within a `period`, the microkernel delivers a temporal fault message to the thread's configured timeout fault handler (`seL4_TimeoutHandler`).
   - The thread is suspended until the next period replenishment, preventing denial-of-service against the UI compositor or root task.

## 4. IPC Paradigm Shift: Explicit Reply Capabilities

In standard seL4 (non-MCS):
- When a client sends a request via `seL4_Call`, a transient, one-time "reply cap" is created automatically in the server thread's CSpace.
- The server replies via `seL4_Reply` or `seL4_ReplyRecv` without needing an explicit capability slot.

In MCS seL4:
- Reply capabilities are explicit first-class kernel objects (`seL4_ReplyObject`).
- Servers allocate dedicated `seL4_Reply` capability slots in their CNode.
- When calling `seL4_Recv` or `seL4_ReplyRecv`, the server passes the `seL4_Reply` capability slot to store the client's reply token.
- This design makes capability distribution and reply delegation strictly accountable, preventing covert storage channels and capability exhaustion.

## 5. Migration Roadmap for KashOS

To migrate KashOS to full MCS operation:
1. **`rootserver` Capability Allocations**:
   - Retype untyped memory into `seL4_SchedContextObject` instances for each spawned protection domain.
   - Configure budgets per domain:
     - `ui-pd`: 16 ms budget / 16 ms period (100% capacity for 60 FPS guaranteed rendering).
     - `input-pd`: 2 ms budget / 8 ms period (responsive interrupt event delivery).
     - `refmon-pd` / `policy-pd`: 5 ms budget / 10 ms period.
     - Client Cells (`personal`, `work`, `untrusted`): 20 ms budget / 50 ms period (40% CPU cap, non-starving).
2. **IPC Buffer & Reply Slot Updates**:
   - Provide each server PD (`refmon-pd`, `kashfs-pd`, `storage-pd`, `net-pd`) with pre-allocated `seL4_Reply` slots.
   - Update `pd_rt` and `rootserver` IPC functions to provide explicit reply capability descriptors during reception.
