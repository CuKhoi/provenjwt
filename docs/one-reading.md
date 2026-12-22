# One reading

A JWT library checks the signature over the payload's bytes, but the application acts on what a JSON
parser makes of those bytes. When a gateway and a backend parse the same payload with two libraries,
both can accept the token and still read different claims. This note states when that can't happen,
and proves it.

## Where readers may differ

RFC 8259 fixes the grammar of JSON and the meaning of its escapes. It leaves five things to the reader:

| RFC 8259 | Left to the reader |
|---|---|
| §4 | a name that appears twice in one object |
| §6 | the range and precision of numbers |
| §8.1 | a byte order mark, and bytes that are not UTF-8 |
| §8.2 | an escape of a lone surrogate, such as `\ud800` |
| §9 | how deep arrays and objects may nest |

`Reader` in [Readers.antt](../crates/theorems/specs/Readers.antt) is one choice for each. A reader's
result is the list of its leaves: each string, number, `true`, `false`, `null`, empty object and empty
array, with the path that leads to it.

The strict reader refuses wherever a choice would come into play: a repeated name, a number that is not
an integer of magnitude below 2^53 (I-JSON, RFC 7493 §2.2), a byte order mark, bytes that are not UTF-8,
a lone surrogate, and nesting deeper than 32.

## What is proved

**`OneReading`**: if the strict reader accepts a text, every reader reads exactly the same leaves, in
the same order. The proof is in [OneReading.antt](../crates/theorems/lemmas/OneReading.antt), with no
axiom.

**Each rule is needed.** For each of the first four rows above, the same file has two readers that
accept one text and read it in two ways, and shows that the strict reader refuses that text. For a byte
order mark, one reader reads the text and the other refuses it. AnTT checks each by computing.

## What the model assumes

- A reader keeps integers of magnitude below 2^53 exact (`number_exact`), as IEEE 754 doubles do.
- A reader reads a grammatical string as RFC 8259 says.
- A reader doesn't reorder an object's names. With no repeated name, the value at each path is the
  same anyway.
- A reader that accepts more than the grammar, such as comments or `NaN`, is not in the model.

## Real libraries

[research/one-reading](../research/one-reading) has 22 tokens and a script that reads them with five JWT
libraries. On 5 of the 22, the libraries that accept the token read different claims. All 5 are numbers:
`9007199254740993` and `2^64` come out exact in Python and rounded in JavaScript, `1.0` and `1e0` are a
float in Python and an integer in JavaScript, and `1e400` is infinity in some and refused by others.
None of these five libraries splits on repeated names: they all keep the last one.

## Not done yet

provenjwt's `verify` doesn't use the strict reader. Today it refuses repeated names, bytes that are not
UTF-8, lone surrogates, a byte order mark and deep nesting, but it lets any number through in claims it
doesn't read. So `OneReading` does not yet cover every payload that provenjwt accepts.
