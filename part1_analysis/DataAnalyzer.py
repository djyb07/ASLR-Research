"""ASLR virtual memory entropy and bit-level randomization analyzer.

Repeatedly executes an address-probe binary, collects sampled virtual addresses
for the STACK, LIB, HEAP, and CODE regions, and evaluates ASLR behavior using:
    - Unique address counts across executions.
    - Bitwise variability masks (number of changing bits and movement granularity).
    - Per-bit and cumulative binary Shannon entropy across 64-bit addresses.

Usage:
    python DataAnalyzer.py <probe_executable_path> <number_of_runs>
"""

import sys
import os
import subprocess
from functools import reduce
import math


def data_collector(probe_file_path, num_of_runs):
    """Execute the probe binary repeatedly and collect parsed virtual addresses.

    Expects each run of the probe to write lines in the format:
        <SECTION>: 0x<hex_address>
    for the STACK, LIB, HEAP, and CODE memory regions.

    Args:
        probe_file_path (str): Path to the compiled probe executable.
        num_of_runs (int): Number of times to execute the probe.

    Returns:
        dict[str, list[int]]: Mapping from memory section name ("STACK", "LIB",
            "HEAP", "CODE") to the list of integer addresses collected across runs.

    Raises:
        subprocess.CalledProcessError: If any probe execution exits with a
            non-zero status code.
    """
    all_results = {"STACK":[], "LIB": [], "HEAP": [], "CODE": []}
    for _ in range(num_of_runs):
        result_one_run = subprocess.run([probe_file_path], capture_output=True, text=True, check=True)
        for line in result_one_run.stdout.splitlines():
            # Extract the section key before ':' and parse the hex address after whitespace
            all_results[line.split(':')[0]].append(int(line.split()[1],16))
    return all_results


def bits_analysis(result_dict):
    """Analyze bitwise address variation, granularity, and visual bitmasks.

    Uses bitwise AND and OR reductions across all collected addresses per section:
        - AND mask: bits that remained 1 in every run.
        - OR mask:  bits that were 1 in at least one run.
        - XOR of OR and AND: bits that changed at least once across runs.

    Args:
        result_dict (dict[str, list[int]]): Mapping of memory section names to
            lists of sampled virtual addresses.

    Returns:
        tuple[dict[str, int], dict[str, int], dict[str, int], dict[str, str]]:
            A 4-tuple containing:
            - simple_look: Count of unique addresses observed per section.
            - changing_bits: Number of bit positions that varied per section.
            - granularity_bits: 0-based index of the least significant varying bit
              (alignment power of two), or -1 if no bits changed (static).
            - visual_results: 64-bit space-grouped nibble strings where 'X' marks
              a varying bit and '0'/'1' marks a constant bit value.
    """
    def and_function(address_list):
        """Return the cumulative bitwise AND of all integers in address_list."""
        return reduce(lambda x,y: x&y, address_list)

    def or_function(address_list):
        """Return the cumulative bitwise OR of all integers in address_list."""
        return reduce(lambda x,y: x|y, address_list)

    simple_look = {key: len(set(result_dict[key])) for key in result_dict}
    or_dict = {key: or_function(result_dict[key]) for key in result_dict}
    and_dict = {key: and_function(result_dict[key]) for key in result_dict}
    # A bit is 1 in xor_dict iff it was 1 in at least one run and 0 in at least one run
    xor_dict = {key: or_dict[key]^and_dict[key] for key in result_dict}
    changing_bits = {key: xor_dict[key].bit_count() for key in result_dict}
    # Isolate lowest set bit via (x & -x); bit_length() - 1 gives its 0-based index (-1 if x == 0)
    granularity_bits = {key: (xor_dict[key]&-xor_dict[key]).bit_length()-1 for key in result_dict}
    # Format 64-bit values into 16 space-separated 4-bit nibbles (64 digits + 15 separators = 79 chars)
    temp1 = {key: f"{xor_dict[key]:079_b}".replace("_", " ").replace("1", "X") for key in result_dict}
    temp2 = {key: f"{and_dict[key]:079_b}".replace("_", " ") for key in result_dict}
    # Overlay 'X' from the changing-bit mask onto the constant bit values from and_dict
    visual_results = {key: "".join("X" if c1 == "X" else c2 for c1, c2 in zip(temp1[key], temp2[key])) for key in result_dict}
    return simple_look, changing_bits, granularity_bits, visual_results


def shannon_entropy(result_dict, num_of_runs):
    """Calculate per-bit and cumulative binary Shannon entropy for each section.

    For each bit position i in [63..0] (MSB to LSB), computes the empirical
    probability p of observing a 1 bit and its binary Shannon entropy:
        H(p) = -(p * log2(p) + (1 - p) * log2(1 - p))
    with H(0) = H(1) = 0.

    Args:
        result_dict (dict[str, list[int]]): Mapping of memory section names to
            lists of sampled virtual addresses.
        num_of_runs (int): Total number of probe runs (sample size per section).

    Returns:
        tuple[dict[str, list[float]], dict[str, float]]: A 2-tuple containing:
            - bits_entropy: Per-section list of 64 bit entropies ordered MSB to LSB.
            - sum_of_entropy: Per-section sum of the 64 individual bit entropies.
    """
    # Empirical probability of each bit (bit 63 down to bit 0) being set to 1
    bits_probability = {key: [sum((num >> i) & 1 for num in result_dict[key])/num_of_runs for i in range(63, -1, -1)] for key in result_dict}
    # Binary Shannon entropy per bit; evaluates to 0 when p == 0 or p == 1
    bits_entropy = {key: [-(p*math.log2(p)+(1-p)*math.log2(1-p)) if (p and (1-p)) else 0 for p in bits_probability[key]] for key in result_dict}
    sum_of_entropy = {key: sum(bits_entropy[key]) for key in result_dict}
    return bits_entropy, sum_of_entropy


def print_results(simple_look, changing_bits, granularity_bits, visual_results, bits_entropy, sum_of_entropy, num_of_runs):
    """Print a formatted ASLR analysis report for each memory section.

    Args:
        simple_look (dict[str, int]): Unique address counts per section.
        changing_bits (dict[str, int]): Changing bit counts per section.
        granularity_bits (dict[str, int]): Lowest changing bit index per section (-1 if static).
        visual_results (dict[str, str]): Formatted 64-bit visual masks per section.
        bits_entropy (dict[str, list[float]]): Per-bit Shannon entropies (MSB to LSB).
        sum_of_entropy (dict[str, float]): Total summed bit entropy per section.
        num_of_runs (int): Number of executions analyzed.
    """
    print("ASLR analysis results for each section:")
    for key in simple_look:
        print(f"{key}:")
        print(f"Unique addresses: {simple_look[key]} in {num_of_runs} runs")
        print(f"Number of changing bits: {changing_bits[key]}")
        if (granularity_bits[key]==-1): 
            print("Move resolution: Static")
        else:
            # 1 << k converts bit index k into byte alignment step size (2^k bytes)
            print(f"Move resolution: {granularity_bits[key]} - jumps of {1 << granularity_bits[key]} bytes")
        # Render zero-entropy bits as '.' and non-zero bits to 1 decimal place
        bits_entropy_format = "][".join("." if x == 0 else f"{x:.1f}" for x in bits_entropy[key])
        print(f"Bits entropy:\n[{bits_entropy_format}]")
        print(f"Sum of the entropy: {sum_of_entropy[key]:.2f} bits")
        print("\nVisual results:\n X - means bit that changed, 1,0 means bit that didn't change (its value)")
        print(f"{visual_results[key]}\n\n")


def main():
    """Parse CLI arguments and run the full ASLR collection and analysis pipeline."""
    # Validate argument count, executable file existence, and decimal run count
    if len(sys.argv) != 3 or not os.path.isfile(sys.argv[1]) or not sys.argv[2].isdecimal():
        print("Usage: DataAnalyzer.py [probe executable path] [number of runs]")
        return
    probe_file_path = sys.argv[1]
    num_of_runs = int(sys.argv[2])
    if num_of_runs <= 0:
        print("number of runs should be above zero")
        return
    results = data_collector(probe_file_path, num_of_runs)
    simple_look, changing_bits, granularity_bits, visual_results = bits_analysis(results)
    bits_entropy, sum_of_entropy = shannon_entropy(results, num_of_runs)
    print_results(simple_look, changing_bits, granularity_bits, visual_results, bits_entropy, sum_of_entropy, num_of_runs)


if __name__=="__main__":
    main()