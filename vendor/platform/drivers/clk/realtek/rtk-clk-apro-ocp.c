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

extern uint32_t pll_ocp_freq_mhz(void);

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

static int ocp_rate_allowed(unsigned long rate)
{
	return rate == 900000000 || rate == 1200000000 ||
	       rate == 1400000000 || rate == 1600000000;
}

static int ocp_determine_rate(struct clk_hw *hw, struct clk_rate_request *req)
{
	if (req->rate < req->min_rate || req->rate > req->max_rate)
		return -EINVAL;
	return ocp_rate_allowed(req->rate) ? 0 : -EINVAL;
}

/* The PLL control word also contains the independent OCP1 selector. */
static int ocp_select(u32 selector)
{
	unsigned long flags;
	u32 value;
	int ret = 0;

	raw_spin_lock_irqsave(&ocp_rate_lock, flags);
	value = __raw_readl((void *)0xb8000200);
	value = (value & ~0x003f0000U) | (selector << 16);
	__raw_writel(value, (void *)0xb8000200);
	wmb();
	if (((__raw_readl((void *)0xb8000200) >> 16) & 0x3f) != selector)
		ret = -EIO;
	raw_spin_unlock_irqrestore(&ocp_rate_lock, flags);
	return ret;
}

static int ocp_set_rate(struct clk_hw *hw, unsigned long rate, unsigned long parent)
{
	u32 start, next, target;

	if (!rtl9607c_lx_timing_ready())
		return -EBUSY;
	if (!ocp_rate_allowed(rate))
		return -EINVAL;
	if ((__raw_readl((void *)0xb800020c) & BIT(18)) ||
	    (__raw_readl((void *)0xb8000380) & 3))
		return -EOPNOTSUPP;

	start = (__raw_readl((void *)0xb8000200) >> 16) & 0x3f;
	target = rate / 50000000 - 2;
	next = start;
	/* Super Boost was tested in 100 MHz steps. CCF serializes rate
	 * changes under the prepare mutex. Sleep outside the register lock.
	 * Intermediate rates are not selectable operating points.
	 */
	while (next != target) {
		if (target == 30 && next < 28)
			next += 2;
		else if (start == 30 && next > target + 2)
			next -= 2;
		else
			next = target;
		if (ocp_select(next)) {
			ocp_select(start);
			return -EIO;
		}
		if (next != target) {
			if (target > start)
				usleep_range(35000, 36000);
			else
				usleep_range(5000, 6000);
		}
	}
	return 0;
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
