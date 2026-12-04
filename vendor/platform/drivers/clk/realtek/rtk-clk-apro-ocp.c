#include <linux/clk.h>
#include <linux/clkdev.h>
#include <linux/err.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/of_irq.h>
#include <linux/delay.h>
#include <linux/spinlock.h>
#include <linux/clk-provider.h>
enum APRO_CLKS {
    APRO_CLK_OCP = 0,
    APRO_CLK_LX,
    APRO_CLK_MAX,
};
static struct clk_onecell_data clk_data;
static struct clk *clks[APRO_CLK_MAX] = { 0 };

uint32_t __attribute__ ((weak))
    pll_ocp_freq_mhz(void)
{
    unsigned int ocp_pll_ctrl0 = __raw_readl((void __iomem *) 0xB8000200);
    unsigned int ocp_pll_ctrl3 = __raw_readl((void __iomem *) 0xB800020C);
    unsigned int oc0_cmugcr = __raw_readl((void __iomem *) 0xB8000380);
    //printk("ocp_pll_ctrl0 = 0x%X, ocp_pll_ctrl3 = 0x%X,oc0_cmugcr = 0x%X \n", ocp_pll_ctrl0, ocp_pll_ctrl3,oc0_cmugcr);
    uint32_t cpu_freq_sel0 = (ocp_pll_ctrl0 >> 16) & ((1 << 6) - 1);
    uint32_t en_DIV2_cpu0 = (ocp_pll_ctrl3 >> 18) & 1;
    uint32_t cmu_mode = (oc0_cmugcr) & ((1 << 2) - 1);
    uint32_t freq_div = (oc0_cmugcr >> 4) & ((1 << 3) - 1);
    uint32_t cpu_mhz = ((cpu_freq_sel0 + 2) * 50) / (1 << en_DIV2_cpu0);
    if (0 != cmu_mode) {
        cpu_mhz /= (1 << freq_div);
    }

    return cpu_mhz;
}

static unsigned int pll_sys_LX_freq_mhz(void)
{
    unsigned int reg_val, LX_freq;

    reg_val = __raw_readl((void __iomem *) 0xBB01F054);
    reg_val &= (0xf);
    LX_freq = 1000 / (reg_val + 5);

    return LX_freq * 1000 * 1000;;
}


extern uint32_t pll_ocp_freq_mhz(void);

/* Runtime CPU rate changes use the invariant LX timer profile. */
#if IS_ENABLED(CONFIG_REALTEK_OTTO_TIMER)
extern bool rtl9607c_lx_timing_ready(void);
#else
static inline bool rtl9607c_lx_timing_ready(void) { return false; }
#endif
static DEFINE_RAW_SPINLOCK(ocp_rate_lock);
static struct clk_hw ocp_hw;

static unsigned long ocp_recalc_rate(struct clk_hw *hw, unsigned long parent)
{
	return (unsigned long)pll_ocp_freq_mhz() * 1000000UL;
}

static int ocp_determine_rate(struct clk_hw *hw, struct clk_rate_request *req)
{
	unsigned long rate = req->rate;

	if (rate < req->min_rate || rate > req->max_rate)
		return -EINVAL;
	if (rate == 900000000 || rate == 1200000000 || rate == 1400000000)
		return 0;
	return -EINVAL;
}

static int ocp_set_rate(struct clk_hw *hw, unsigned long rate, unsigned long parent)
{
	unsigned long flags;
	u32 old, value, selector;
	int ret = 0;

	if (!rtl9607c_lx_timing_ready())
		return -EBUSY;
	if (rate != 900000000 && rate != 1200000000 && rate != 1400000000)
		return -EINVAL;
	/* Validated encoding requires unity CPU and CMU dividers. */
	if ((__raw_readl((void *)0xb800020c) & BIT(18)) ||
	    (__raw_readl((void *)0xb8000380) & 3))
		return -EOPNOTSUPP;
	selector = (rate / 50000000 - 2) << 16;
	raw_spin_lock_irqsave(&ocp_rate_lock, flags);
	old = __raw_readl((void *)0xb8000200);
	value = (old & ~0x003f0000U) | selector;
	__raw_writel(value, (void *)0xb8000200);
	wmb();
	if ((__raw_readl((void *)0xb8000200) & 0x003f0000U) != selector) {
		__raw_writel((__raw_readl((void *)0xb8000200) & ~0x003f0000U) |
			     (old & 0x003f0000U), (void *)0xb8000200);
		wmb();
		ret = -EIO;
	}
	raw_spin_unlock_irqrestore(&ocp_rate_lock, flags);
	return ret;
}

static const struct clk_ops ocp_ops = {
	.recalc_rate = ocp_recalc_rate,
	.determine_rate = ocp_determine_rate,
	.set_rate = ocp_set_rate,
};

static void __init apro_clocks_init(struct device_node *np)
{
    u32 ocp_clk = 0, lx_clk = 0;

    ocp_clk = pll_ocp_freq_mhz() * 1000 * 1000;
    struct clk_init_data init = { .name = "ocp", .ops = &ocp_ops,
        .flags = CLK_GET_RATE_NOCACHE };
    ocp_hw.init = &init;
    clks[APRO_CLK_OCP] = clk_register(NULL, &ocp_hw);

    if (IS_ERR(clks[APRO_CLK_OCP])) {
        printk("[%s %d] apro_clocks_init failed!!!!\n", __func__,
               __LINE__);
    }


    lx_clk = pll_sys_LX_freq_mhz();
    clks[APRO_CLK_LX] =
        clk_register_fixed_rate(NULL, "LX", NULL, 0, lx_clk);

    if (IS_ERR(clks[APRO_CLK_LX])) {
        printk("[%s %d] apro_clocks_init failed!!!!\n", __func__,
               __LINE__);
    }


    clk_data.clks = clks;
    clk_data.clk_num = ARRAY_SIZE(clks);
    of_clk_add_provider(np, of_clk_src_onecell_get, &clk_data);

    printk("[%s]clk_data.clk_num=%d, ocp=%u, lx=%u\n", __func__,
           clk_data.clk_num, ocp_clk, lx_clk);

}

CLK_OF_DECLARE(apro, "rtk,apro-ocpclk", apro_clocks_init);
