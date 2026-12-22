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

[research/one-reading](../research/one-reading) makes 22 tokens and reads them with 12 JWT libraries in
eight languages, each in its own container. Where the libraries that accept a token read different claims:

- **Numbers (§6).** `9007199254740993` is exact in most libraries but `9007199254740992` in both Node
  libraries and in golang-jwt, which read numbers as doubles. `2^64` is exact in some, a double in others,
  and a string in firebase/php-jwt. `-0` stays negative in some and is `0` in others. An `exp` of
  `4102444800.9` is cut to `4102444800` by two Java libraries and rounded up to `4102444801` by .NET. An
  `exp` of `1e400` is refused by most, and read as infinity, a token that never expires, by a few.
- **Bytes that are not UTF-8 (§8.1).** Four libraries put U+FFFD in their place; ruby-jwt keeps the raw bytes.
- **A lone surrogate (§8.2).** golang-jwt reads `\ud800` as U+FFFD; seven others keep it.
- **Repeated names (§4).** No split: every library that accepts them keeps the last value. jjwt, nimbus and
  the Rust library refuse some of them.

So three of the five choices split real libraries today. Exact versions and per-token results are in each
folder's Dockerfile and reader.

## In provenjwt

By default `verify` refuses repeated names, bytes that are not UTF-8, lone surrogates, a byte order mark and
deep nesting, but lets any number through in claims it doesn't read. With `Config.one_reading` set, it also
refuses a number that is not an integer of magnitude below 2^53. **`ReadOneWay`** in
[Statements.antt](../crates/theorems/specs/Statements.antt) then says: the strict reader accepts the payload
of every accepted token, so by `OneReading` every reader with a depth limit of at least 32 reads it the same
way. The proof that the parser's acceptance implies the strict reader's is in
[Strict.antt](../crates/theorems/lemmas/Strict.antt).

## Not done yet

`one_reading` is off by default, so that tokens accepted today stay accepted. With it off, `OneReading`
does not cover a payload with such a number.
