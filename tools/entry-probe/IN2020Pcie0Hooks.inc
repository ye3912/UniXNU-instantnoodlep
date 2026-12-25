/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* IN2020 dynamic cmd_db rail helpers, 64-bit inbound DMA iATU, and synchronous PCIe0 bring-up. */

static bool in2020_pcie_force_power = false;

static bool
in2020_vote_wlan_rails(void)
{
	static const struct {
		const char *name;
		uint32_t mv;
	} kWlanRails[] = {
		{ "smpa6",  950 },
		{ "smpf2",  950 },
		{ "smpa4", 1800 },
		{ "smpa5", 1900 },
		{ "smpc8", 1350 },
		{ "ldoc5", 1800 },
	};
	bool all_ok = true;
	for (unsigned i = 0; i < sizeof(kWlanRails) / sizeof(kWlanRails[0]); ++i) {
		const bool ok = alioth_rpmh_rail_vote(kWlanRails[i].name, kWlanRails[i].mv);
		printf("SMWIFI217 RAIL name=%s mv=%u ok=%u\n", kWlanRails[i].name, kWlanRails[i].mv, ok ? 1U : 0U);
		if (!ok) all_ok = false;
	}
	sleep_ms(10);
	return all_ok;
}

uint32_t
in2020_pcie_dma_window64_region(uint32_t region, uint32_t pci_base, uint64_t system_base, uint32_t size)
{
	if (region < 1 || region > 7) return 0;
	const uint32_t r = 0x100 + region * 0x200;   /* inbound region 1..7 */
	const uint32_t sys_lo = (uint32_t)(system_base & 0xffffffffULL);
	const uint32_t sys_hi = (uint32_t)(system_base >> 32);

	if (blocks[4].va == 0 || size == 0 || pci_base + size < pci_base || pci_base + size - 1 < pci_base) {
		return 0;
	}
	wr(reg(4, r + 0x04), 0);
	wr(reg(4, r + 0x00), 0);
	wr(reg(4, r + 0x08), pci_base);
	wr(reg(4, r + 0x0c), 0);
	wr(reg(4, r + 0x10), pci_base + size - 1);
	wr(reg(4, r + 0x20), 0);
	wr(reg(4, r + 0x14), sys_lo);
	wr(reg(4, r + 0x18), sys_hi);
	wr(reg(4, r + 0x04), PCIE_ATU_ENABLE);
	__asm__ volatile("dsb sy" ::: "memory");
	const uint32_t ctrl1 = rd(reg(4, r + 0x00));
	const uint32_t ctrl2 = rd(reg(4, r + 0x04));
	const uint32_t lbar  = rd(reg(4, r + 0x08));
	const uint32_t lar   = rd(reg(4, r + 0x10));
	const uint32_t tgt_lo = rd(reg(4, r + 0x14));
	const uint32_t tgt_hi = rd(reg(4, r + 0x18));
	const uint32_t ular  = rd(reg(4, r + 0x20));
	printf("SMWIFI217 IATU%u c1=0x%x c2=0x%x base=0x%x lim=0x%x ulim=0x%x tgt=0x%x_%08x\n",
	       region, ctrl1, ctrl2, lbar, lar, ular, tgt_hi, tgt_lo);
	return (ctrl2 & PCIE_ATU_ENABLE) && tgt_lo == sys_lo && tgt_hi == sys_hi ? ctrl2 : 0;
}

uint32_t
in2020_pcie_dma_window64(uint32_t pci_base, uint64_t system_base, uint32_t size)
{
	return in2020_pcie_dma_window64_region(1, pci_base, system_base, size);
}

void
in2020_pcie_dump_diag(void)
{
	if (blocks[6].va != 0) {
		printf("SMWIFI217 RC_DIAG cmd=0x%x bar0=0x%x bar1=0x%x bus=0x%x mem=0x%x pref=0x%x dev=0x%x lnk=0x%x aer_ue=0x%x aer_ce=0x%x rsta=0x%x\n",
		       rd(reg(6, 0x04)), rd(reg(6, 0x10)), rd(reg(6, 0x14)), rd(reg(6, 0x18)),
		       rd(reg(6, 0x20)), rd(reg(6, 0x24)), rd(reg(6, 0x78)), rd(reg(6, 0x80)),
		       rd(reg(6, 0x104)), rd(reg(6, 0x110)), rd(reg(6, 0x130)));
		printf("SMWIFI217 RC_AER hdr=%08x %08x %08x %08x mask=0x%x src=0x%x\n",
		       rd(reg(6, 0x11c)), rd(reg(6, 0x120)), rd(reg(6, 0x124)), rd(reg(6, 0x128)),
		       rd(reg(6, 0x108)), rd(reg(6, 0x134)));
	}
	if (blocks[1].va != 0) {
		printf("SMWIFI217 PARF_DIAG sys=0x%x slv=0x%x halt_v2=0x%x sid_cfg=0x%x ltssm=0x%x\n",
		       rd(reg(1, 0x00)), rd(reg(1, 0x358)), rd(reg(1, 0x1a8)),
		       rd(reg(1, 0x2c00)), rd(reg(1, 0x1b0)));
	}
}

static uint8_t
in2020_pcie_crc8_bdf(uint16_t bdf)
{
	uint8_t crc = 0;
	const uint8_t bytes[2] = { (uint8_t)(bdf >> 8), (uint8_t)(bdf & 0xffu) };
	for (unsigned b = 0; b < 2; ++b) {
		crc ^= bytes[b];
		for (int bit = 0; bit < 8; ++bit) {
			crc = (crc & 0x80u) ? (uint8_t)((crc << 1) ^ 0x07u) : (uint8_t)(crc << 1);
		}
	}
	return crc;
}

static void
in2020_pcie_config_sid(void)
{
	if (blocks[1].va == 0) return;
	const uint32_t cfg_before = rd(reg(1, 0x2c00));
	const uint32_t halt_v2_before = rd(reg(1, 0x1a8));
	/* qcom_pcie_init_2_7_0: enable PARF_AXI_MSTR_WR_ADDR_HALT_V2 bit 31 (0x1a8). */
	wr(reg(1, 0x1a8), halt_v2_before | (1u << 31));
	const uint32_t halt_v2_after = rd(reg(1, 0x1a8));
	/* qcom_pcie_config_sid_1_9_0: zero 256-entry BDF->SID hash table (PARF+0x2000),
	 * clear BDF_TO_SID_BYPASS (PARF+0x2c00 bit 0), map BDF 0x0100 -> sid_offset 1 (0x1c01).
	 * Entry 0 (0x00000000) maps BDF 0x0000 -> sid_offset 0 (0x1c00). */
	for (unsigned i = 0; i < 256; ++i) {
		wr(reg(1, 0x2000 + 4 * i), 0);
	}
	wr(reg(1, 0x2c00), cfg_before & ~1u);
	const uint8_t hash = in2020_pcie_crc8_bdf(0x0100u);
	const uint32_t entry = (0x0100u << 16) | (1u << 8);
	wr(reg(1, 0x2000 + 4 * (uint32_t)hash), entry);
	__asm__ volatile("dsb sy" ::: "memory");
	const uint32_t cfg_after = rd(reg(1, 0x2c00));
	const uint32_t entry_rb = rd(reg(1, 0x2000 + 4 * (uint32_t)hash));
	/* Program RC Type-1 Memory Base/Limit to cover ONLY outbound BAR0 (0x60300000..0x603fffff, 1 MiB)
	 * so inbound MSI writes to 0x60400040 (iATU0) and DMA to 0xa0000000+ (iATU1) are strictly OUTSIDE
	 * the downstream bridge window and forward upstream instead of triggering Unsupported Request! */
	uint32_t mem_before = 0, mem_after = 0, pref_after = 0;
	if (blocks[6].va != 0) {
		mem_before = rd(reg(6, 0x20));
		const uint32_t misc = rd(reg(6, 0x8bc));
		wr(reg(6, 0x8bc), misc | 1u);
		wr(reg(6, 0x10), 0);
		wr(reg(6, 0x14), 0);
		wr(reg(6, 0x20), 0x60306030u);
		wr(reg(6, 0x24), 0x0000fff0u);
		wr(reg(6, 0x28), 0);
		wr(reg(6, 0x2c), 0);
		wr(reg(6, 0x8bc), misc & ~1u);
		/* Clear stale AER & DevStatus error bits from enumeration/link-up. */
		wr(reg(6, 0x104), rd(reg(6, 0x104)));
		wr(reg(6, 0x110), rd(reg(6, 0x110)));
		wr(reg(6, 0x78), (rd(reg(6, 0x78)) & 0xffffu) | (0x000fu << 16));
		mem_after = rd(reg(6, 0x20));
		pref_after = rd(reg(6, 0x24));
	}
	printf("SMWIFI217 BDF_SID cfg=0x%x->0x%x hash=0x%02x entry=0x%x halt_v2=0x%x->0x%x rc_mem=0x%x->0x%x pref=0x%x\n",
	       cfg_before, cfg_after, hash, entry_rb, halt_v2_before, halt_v2_after, mem_before, mem_after, pref_after);
}

int
in2020_pcie0_bringup(int run_msi_test)
{
	if (pcie_completed_step >= 17) {
		in2020_pcie_config_sid();
		return (int)pcie_completed_step;
	}
	in2020_pcie_force_power = true;
	in2020_pcie_quiet = true;
	pcie_pause_ms = 0;
	pcie_skip_steps = 0;
	if (!map_all()) {
		in2020_pcie_quiet = false;
		printf("SMWIFI217 PCIE map_all failed\n");
		return -1;
	}
	pcie_last_step = run_msi_test ? 19 : 17;
	run_steps();
	in2020_pcie_quiet = false;
	in2020_pcie_config_sid();
	printf("SMWIFI217 PCIE completed_step=%u\n", pcie_completed_step);
	return (int)pcie_completed_step;
}
