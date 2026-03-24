# Hidden Cipher 2 Write-up

## Summary
The binary asks a math question, checks the answer, then prints a list of encoded integers. Each encoded value is the original flag byte multiplied by the correct answer. To recover the flag, parse the integers and divide by the answer.

## Key Observations
- `main` seeds `rand()` with `time()` and calls `generate_math_question`.
- The question format is: `What is %d %c %d?`
- The operator is one of `+`, `-`, or `*`, and the function returns the correct answer.
- If the user input is wrong, the program exits.
- `encode_flag(flag, answer)` prints: `Encoded flag values:` then each byte as `byte * answer` with commas.

## Core Logic
- `generate_math_question`:
  - Picks two small integers (1..10 and 0..8 range derived from `rand()` math).
  - Picks an operator (`+`, `-`, or `*`).
  - Returns the correct integer result.
- `encode_flag`:
  - For each byte `b` in the flag: prints `b * answer`.
  - Output is a comma-separated list of decimal values.

## Solve Strategy
1. Connect to the service and read the math question.
2. Compute the correct answer and send it.
3. Read the encoded list.
4. For each value `v`, compute `b = v / answer` and convert to ASCII.

## Notes
- If the operator is `-`, the function swaps operands to keep the result non-negative.
- The answer must divide each encoded value cleanly.
- The local `flag.txt` is a placeholder; the real flag is only on the remote.
