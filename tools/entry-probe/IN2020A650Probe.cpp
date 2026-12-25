// SPDX-License-Identifier: BSD-2-Clause-Patent
// Order 5 (gpu.md): OnePlus 8 Pro (IN2020 / SM8250) Adreno A650 kernel driver bring-up entry.
// Runs GpuPowerBoard + CX/SMMU/GMU cold start + ZAP PAS 13 + CP SQE ring + client BO/PM4 fence test.

#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <libkern/libkern.h>
#include <mach/vm_prot.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

#include "Sm8250GpuReadOnly.h"
#include "Sm8250GpuCx.h"
#include "Sm8250AliothGmu.h"

namespace {
volatile uint32_t gIn2020A650BackendReady = 0;
}

extern "C" void
sm8250_alioth_metal_backend_ready(void)
{
    __atomic_store_n(&gIn2020A650BackendReady, 1U, __ATOMIC_RELEASE);
    printf("SMGPU206 BACKEND ready=1\n");
}

extern "C" void
in2020_a650_gpu_start(void)
{
    static uint32_t started = 0;
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&started, &expected, 1U, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return;
    }
    unsigned mode = 0;
    PE_parse_boot_argn("sm8250-gpu-alioth", &mode, sizeof(mode));
    printf("SMGPU206 BEGIN mode=%u\n", mode);
    gpuProbeReadOnly();
    gpuProbeCx();
    gpuProbeAliothGmu();
    printf("SMGPU206 DONE mode=%u ready=%u\n",
           mode, __atomic_load_n(&gIn2020A650BackendReady, __ATOMIC_ACQUIRE));
}
