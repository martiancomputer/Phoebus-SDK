# RTL9607C serial console

The board uses a 200 MHz UART input clock with a bit period of
`16 * divisor + 24` clock cycles. The earlier 197235200 Hz pseudo-clock
compensated for the extra cycles only at 115200 baud. It selected divisor 13
for a 921600 request, producing approximately 862069 baud.

U-Boot and the Linux 8250 board quirk now use the physical clock and the same
calculation. At nominal 921600 they select divisor 12, approximately 925926
baud (0.47% high). The quirk is gated by `realtek,rtl9607c-uart`; generic UARTs
retain their existing implementation. No PLL is programmed by this change.

The active U-Boot baud is passed to `console=ttyS0,<rate>`. Early output keeps
the inherited divisor, the normal 8250 console uses the board callback, and
the supervised console follows that command line. The recovery default is
115200; baud tests do not require saving the environment.

At 460800 and above, the getty service lowers the receive FIFO trigger to one
byte and routes the UART IRQ to online logical CPU2 using the standard sysfs
and procfs interfaces. This was measured to eliminate FIFO overruns seen with
CPU0's vendor interrupt load. `SERIAL_RX_CPU` overrides the selected CPU; `-`
disables affinity tuning. Lower rates preserve their ordinary defaults. Missing
or failed tuning warns without preventing the console from starting.

An ESP32-C3 native USB Serial/JTAG port ignores host CDC line coding. Changing
a terminal's nominal baud cannot select the GPIO UART rate. Bridge firmware
must provide an explicit configuration mechanism. Its physical RX/TX mapping
must match the wiring, independently of the chip's default pin labels.

For binary measurements, stop the interactive console and use a dedicated raw
TTY program with an independent recovery connection. An interactive line editor
can restore cached terminal settings; an earlier XOFF can also leave output
paused. Verify CRC and UART framing/overrun counters rather than relying on a
reported baud alone. After YMODEM sender exit, wait for U-Boot's cleanup/prompt
before issuing another command; its receive FIFO can overflow during cleanup.
