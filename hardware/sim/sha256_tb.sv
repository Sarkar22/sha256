// SHA-256 self-checking testbench
// Vectors verified against sha256sum / OpenSSL / Python hashlib (FIPS 180-4)
// Compile: iverilog -g2012 -o sha256_tb.vvp sha256_tb.sv sha256.sv sha256_round.sv
`timescale 1ns/1ps

module sha256_tb;

reg clk, rst_n;
initial clk = 0;
always #5 clk = ~clk;

// -------------------------------------------------------------------------
// Test vector 1: SHA-256("")
// Padded block: 80000000 followed by 15 zero words (message length = 0)
// Expected:     e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
// -------------------------------------------------------------------------
localparam [511:0] MSG_EMPTY  = {32'h80000000, 480'd0};
localparam [255:0] HASH_EMPTY = 256'he3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855;

// -------------------------------------------------------------------------
// Test vector 2: SHA-256("abc")  (0x61 0x62 0x63, length = 24 bits = 0x18)
// Padded block: 61626380 00000000 ... 00000000 00000018
// Expected:     ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
// -------------------------------------------------------------------------
localparam [511:0] MSG_ABC  = {32'h61626380, 448'd0, 32'h00000018};
localparam [255:0] HASH_ABC = 256'hba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad;

// -------------------------------------------------------------------------
// DUT
// -------------------------------------------------------------------------
reg  [511:0] data_in;
reg          start;
wire [255:0] hash_out;
wire         valid;

sha256 uut (
    .clk(clk), .rst_n(rst_n),
    .start(start), .data_in(data_in),
    .hash_out(hash_out), .valid(valid)
);

integer fail = 0;

// -------------------------------------------------------------------------
// Stimulus + checking
// start is asserted for one cycle; 64 cycles later valid fires and hash_out is ready.
// -------------------------------------------------------------------------
initial begin
    rst_n   = 0;
    start   = 0;
    data_in = 0;
    repeat(2) @(posedge clk);
    rst_n = 1;
    @(posedge clk);

    // ---- Vector 1: empty string ----
    data_in = MSG_EMPTY;
    start   = 1'b1;
    @(posedge clk);            // cycle 0: state loaded
    start   = 1'b0;
    repeat(64) @(posedge clk); // cycles 1..64: 64 compression rounds
    if (hash_out !== HASH_EMPTY) begin
        $display("FAIL  SHA256(\"\")");
        $display("      got %h", hash_out);
        $display("      exp %h", HASH_EMPTY);
        fail = fail + 1;
    end else begin
        $display("PASS  SHA256(\"\") = %h", hash_out);
    end
    if (!valid) begin
        $display("FAIL  valid not asserted for empty-string vector");
        fail = fail + 1;
    end

    // ---- Vector 2: "abc" ----
    data_in = MSG_ABC;
    start   = 1'b1;
    @(posedge clk);
    start   = 1'b0;
    repeat(64) @(posedge clk);
    if (hash_out !== HASH_ABC) begin
        $display("FAIL  SHA256(\"abc\")");
        $display("      got %h", hash_out);
        $display("      exp %h", HASH_ABC);
        fail = fail + 1;
    end else begin
        $display("PASS  SHA256(\"abc\") = %h", hash_out);
    end
    if (!valid) begin
        $display("FAIL  valid not asserted for abc vector");
        fail = fail + 1;
    end

    $display();
    if (fail == 0)
        $display("PASS – SHA-256 all vectors correct");
    else
        $display("FAIL – %0d check(s) failed", fail);

    $finish;
end

endmodule
