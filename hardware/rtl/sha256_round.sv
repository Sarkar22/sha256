// SHA-256 compression step — purely combinational (FIPS 180-4 §6.2.2 steps 3–4).
// Advances the eight working variables by one round given K[t] and W[t].
// No functions, no tasks: all logic expressed as assign chains.
module sha256_round (
    input  wire [31:0] a_in, b_in, c_in, d_in,
    input  wire [31:0] e_in, f_in, g_in, h_in,
    input  wire [31:0] k,            // K[t] — round constant
    input  wire [31:0] w,            // W[t] — message schedule word
    output wire [31:0] a_out, b_out, c_out, d_out,
    output wire [31:0] e_out, f_out, g_out, h_out
);

// Σ1(e) = ROTR6(e) ⊕ ROTR11(e) ⊕ ROTR25(e)
wire [31:0] sigma1_e = {e_in[ 5:0], e_in[31: 6]}
                     ^ {e_in[10:0], e_in[31:11]}
                     ^ {e_in[24:0], e_in[31:25]};

// Ch(e, f, g) = (e ∧ f) ⊕ (¬e ∧ g)
wire [31:0] ch_efg   = (e_in & f_in) ^ (~e_in & g_in);

// T1 = h + Σ1(e) + Ch(e,f,g) + K[t] + W[t]  (mod 2^32 — implicit truncation)
wire [31:0] t1       = h_in + sigma1_e + ch_efg + k + w;

// Σ0(a) = ROTR2(a) ⊕ ROTR13(a) ⊕ ROTR22(a)
wire [31:0] sigma0_a = {a_in[ 1:0], a_in[31: 2]}
                     ^ {a_in[12:0], a_in[31:13]}
                     ^ {a_in[21:0], a_in[31:22]};

// Maj(a, b, c) = (a ∧ b) ⊕ (a ∧ c) ⊕ (b ∧ c)
wire [31:0] maj_abc  = (a_in & b_in) ^ (a_in & c_in) ^ (b_in & c_in);

// T2 = Σ0(a) + Maj(a,b,c)
wire [31:0] t2       = sigma0_a + maj_abc;

// New working variables (FIPS 180-4 §6.2.2 step 3)
assign a_out = t1 + t2;
assign b_out = a_in;
assign c_out = b_in;
assign d_out = c_in;
assign e_out = d_in + t1;
assign f_out = e_in;
assign g_out = f_in;
assign h_out = g_in;

endmodule
