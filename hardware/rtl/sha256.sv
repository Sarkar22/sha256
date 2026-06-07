// SHA-256 hash core (FIPS 180-4 §6.2.2) — iterative architecture.
// Accepts one padded 512-bit block; produces a 256-bit digest in 64 clock cycles.
//
// Protocol:
//   Assert start for exactly one cycle with data_in stable.
//   valid pulses high for one cycle exactly 64 cycles after start.
//   hash_out is stable while valid is high.
//
// Byte order: data_in[511:480] = first message word W[0] (big-endian, FIPS §5.1.1).
//
// Compile: iverilog -g2012 ...
module sha256 (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [511:0] data_in,
    output logic [255:0] hash_out,
    output logic         valid
);

// --- Initial hash values (FIPS 180-4 §5.3.3) ---
localparam [31:0] IV0 = 32'h6a09e667,
                  IV1 = 32'hbb67ae85,
                  IV2 = 32'h3c6ef372,
                  IV3 = 32'ha54ff53a,
                  IV4 = 32'h510e527f,
                  IV5 = 32'h9b05688c,
                  IV6 = 32'h1f83d9ab,
                  IV7 = 32'h5be0cd19;

// --- Round constant K[t] ROM (FIPS 180-4 §4.2.2) —– combinational MUX ---
logic [5:0]  round;
logic [31:0] k_t;

always_comb begin
    case (round)
        6'd0:  k_t = 32'h428a2f98; 6'd1:  k_t = 32'h71374491;
        6'd2:  k_t = 32'hb5c0fbcf; 6'd3:  k_t = 32'he9b5dba5;
        6'd4:  k_t = 32'h3956c25b; 6'd5:  k_t = 32'h59f111f1;
        6'd6:  k_t = 32'h923f82a4; 6'd7:  k_t = 32'hab1c5ed5;
        6'd8:  k_t = 32'hd807aa98; 6'd9:  k_t = 32'h12835b01;
        6'd10: k_t = 32'h243185be; 6'd11: k_t = 32'h550c7dc3;
        6'd12: k_t = 32'h72be5d74; 6'd13: k_t = 32'h80deb1fe;
        6'd14: k_t = 32'h9bdc06a7; 6'd15: k_t = 32'hc19bf174;
        6'd16: k_t = 32'he49b69c1; 6'd17: k_t = 32'hefbe4786;
        6'd18: k_t = 32'h0fc19dc6; 6'd19: k_t = 32'h240ca1cc;
        6'd20: k_t = 32'h2de92c6f; 6'd21: k_t = 32'h4a7484aa;
        6'd22: k_t = 32'h5cb0a9dc; 6'd23: k_t = 32'h76f988da;
        6'd24: k_t = 32'h983e5152; 6'd25: k_t = 32'ha831c66d;
        6'd26: k_t = 32'hb00327c8; 6'd27: k_t = 32'hbf597fc7;
        6'd28: k_t = 32'hc6e00bf3; 6'd29: k_t = 32'hd5a79147;
        6'd30: k_t = 32'h06ca6351; 6'd31: k_t = 32'h14292967;
        6'd32: k_t = 32'h27b70a85; 6'd33: k_t = 32'h2e1b2138;
        6'd34: k_t = 32'h4d2c6dfc; 6'd35: k_t = 32'h53380d13;
        6'd36: k_t = 32'h650a7354; 6'd37: k_t = 32'h766a0abb;
        6'd38: k_t = 32'h81c2c92e; 6'd39: k_t = 32'h92722c85;
        6'd40: k_t = 32'ha2bfe8a1; 6'd41: k_t = 32'ha81a664b;
        6'd42: k_t = 32'hc24b8b70; 6'd43: k_t = 32'hc76c51a3;
        6'd44: k_t = 32'hd192e819; 6'd45: k_t = 32'hd6990624;
        6'd46: k_t = 32'hf40e3585; 6'd47: k_t = 32'h106aa070;
        6'd48: k_t = 32'h19a4c116; 6'd49: k_t = 32'h1e376c08;
        6'd50: k_t = 32'h2748774c; 6'd51: k_t = 32'h34b0bcb5;
        6'd52: k_t = 32'h391c0cb3; 6'd53: k_t = 32'h4ed8aa4a;
        6'd54: k_t = 32'h5b9cca4f; 6'd55: k_t = 32'h682e6ff3;
        6'd56: k_t = 32'h748f82ee; 6'd57: k_t = 32'h78a5636f;
        6'd58: k_t = 32'h84c87814; 6'd59: k_t = 32'h8cc70208;
        6'd60: k_t = 32'h90befffa; 6'd61: k_t = 32'ha4506ceb;
        6'd62: k_t = 32'hbef9a3f7; 6'd63: k_t = 32'hc67178f2;
        default: k_t = 32'h0;
    endcase
end

// --- Message schedule window ---
// Invariant at the start of round t: w_sched[i] = W[t+i], i = 0..15.
// w_sched[0] is the word consumed this round; the window slides after each step.
logic [31:0] w_sched [0:15];

// σ1(W[t+14]) = ROTR17 ⊕ ROTR19 ⊕ SHR10  — for next W expansion
wire [31:0] lsig1 = {w_sched[14][16:0], w_sched[14][31:17]}
                  ^ {w_sched[14][18:0], w_sched[14][31:19]}
                  ^ (w_sched[14] >> 10);

// σ0(W[t+1])  = ROTR7  ⊕ ROTR18 ⊕ SHR3
wire [31:0] lsig0 = {w_sched[ 1][ 6:0], w_sched[ 1][31: 7]}
                  ^ {w_sched[ 1][17:0], w_sched[ 1][31:18]}
                  ^ (w_sched[ 1] >> 3);

// W[t+16] = σ1(W[t+14]) + W[t+9] + σ0(W[t+1]) + W[t]  (FIPS 180-4 §6.2.2 step 1)
wire [31:0] w_new = lsig1 + w_sched[9] + lsig0 + w_sched[0];

// --- Compression round instance ---
logic [31:0] a, b, c, d, e, f, g, h;
wire  [31:0] a_nx, b_nx, c_nx, d_nx;
wire  [31:0] e_nx, f_nx, g_nx, h_nx;

sha256_round u_round (
    .a_in(a),  .b_in(b),  .c_in(c),  .d_in(d),
    .e_in(e),  .f_in(f),  .g_in(g),  .h_in(h),
    .k(k_t),
    .w(w_sched[0]),
    .a_out(a_nx), .b_out(b_nx), .c_out(c_nx), .d_out(d_nx),
    .e_out(e_nx), .f_out(f_nx), .g_out(g_nx), .h_out(h_nx)
);

// --- Sequential datapath ---
logic busy;
integer i;

always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
        a <= '0;  b <= '0;  c <= '0;  d <= '0;
        e <= '0;  f <= '0;  g <= '0;  h <= '0;
        for (i = 0; i < 16; i++) w_sched[i] <= '0;
        round    <= '0;
        busy     <= 1'b0;
        valid    <= 1'b0;
        hash_out <= '0;
    end else begin
        valid <= 1'b0;

        if (start) begin
            // Unpack big-endian block: data_in[511:480] = W[0], ..., data_in[31:0] = W[15]
            for (i = 0; i < 16; i++)
                w_sched[i] <= data_in[511 - i*32 -: 32];
            a     <= IV0;  b <= IV1;  c <= IV2;  d <= IV3;
            e     <= IV4;  f <= IV5;  g <= IV6;  h <= IV7;
            round <= 6'd0;
            busy  <= 1'b1;
        end else if (busy) begin
            // Advance working variables
            a <= a_nx;  b <= b_nx;  c <= c_nx;  d <= d_nx;
            e <= e_nx;  f <= f_nx;  g <= g_nx;  h <= h_nx;

            // Slide message schedule window; new word enters at position 15
            for (i = 0; i < 15; i++) w_sched[i] <= w_sched[i+1];
            w_sched[15] <= w_new;

            if (round == 6'd63) begin
                busy     <= 1'b0;
                valid    <= 1'b1;
                hash_out <= {IV0 + a_nx, IV1 + b_nx, IV2 + c_nx, IV3 + d_nx,
                             IV4 + e_nx, IV5 + f_nx, IV6 + g_nx, IV7 + h_nx};
            end else begin
                round <= round + 6'd1;
            end
        end
    end
end

endmodule
