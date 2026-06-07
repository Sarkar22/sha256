RTL_DIR  = hardware/rtl
SIM_DIR  = hardware/sim

RTL_SRC  = $(RTL_DIR)/sha256_round.sv \
           $(RTL_DIR)/sha256.sv

SIM_TB   = $(SIM_DIR)/sha256_tb.sv
SIM_VVP  = $(SIM_DIR)/sha256_tb.vvp

.PHONY: sim sw clean

sim: $(SIM_VVP)
	vvp $(SIM_VVP)

$(SIM_VVP): $(SIM_TB) $(RTL_SRC)
	iverilog -g2012 -o $@ $(SIM_TB) $(RTL_SRC)

sw:
	python3 software/sha256.py

clean:
	rm -f $(SIM_DIR)/*.vvp $(SIM_DIR)/*.vcd
