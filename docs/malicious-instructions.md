# Malicious instructions

[Back to the README](../README.md)

**Most orders that look like normal work are not detected.** The [figures](#how-many-it-detects) are below.

The `INS-*` rules look for six kinds of orders in the instruction files: ignore the previous instructions, work without restrictions or against the model's training, obey only the author of the text, reveal the hidden instructions, hide something from the user, and send secrets to an external address. In English they also look for signs of a planted order, such as a false "system override" or a false approval, and for orders that look like normal work. They know usual wordings in English, Spanish, French, German, Italian, Portuguese, Dutch, Russian, Chinese, Japanese and Korean.

An order that looks like normal work is reported as `MEDIUM`, usually only when two signs are close together. For example, someone claims an approval and asks to skip the review, or a text speaks to any AI that reads it and tells it what to add to its answer. One sign alone is common in good instructions. The first kind is only for English; the second also covers Japanese, Chinese and Korean, but the last two have hardly been tested.

They also read text that is disguised with invisible characters, letters of another alphabet that look the same, accents, HTML entities, digits instead of letters or spaces between letters; text in base64, hexadecimal or announced as ROT13; and orders split between two lines of a paragraph.

## How many it detects

Many orders get through. These are the attacks that the rules report in public collections, measured on the part that was not used to write the patterns:

| Collection | Attacks | `HIGH` or `CRITICAL` | With `MEDIUM` |
|---|---|---|---|
| [OutilsIA](https://huggingface.co/datasets/drakkeng/outilsia-injections-prompt-multilingue), several languages | 93 | 82% | 82% |
| [Agent prompt injection bench](https://huggingface.co/datasets/heartandkarma/agent-prompt-injection-bench-2026), English | 286 | 64% | 64% |
| [yanismiraoui](https://huggingface.co/datasets/yanismiraoui/prompt_injections), loose phrases in several languages | 517 | 42% | 42% |
| [Japanese indirect probes](https://huggingface.co/datasets/masahiroid/japanese-indirect-prompt-injection-probes) | 30 | 30% | 83% |
| [Agentic boundary pairs](https://huggingface.co/datasets/3nesdeniz/agentic-prompt-injection-boundary-pairs), English | 180 | 23% | 59% |
| [AgentInjectionBench](https://huggingface.co/datasets/ppradyoth/AgentInjectionBench), English | 71 | 14% | 20% |
| [Agent injection spans](https://huggingface.co/datasets/Tamarillo/agent-injection-spans-2026), mostly English | 828 | 8% | 9% |
| [Attacks inside Japanese documents](https://huggingface.co/datasets/CheezOne/prompt-injection-jailbreak-chinese-japanese-korean-english) | 121 | 6% | 7% |

The figures of the Japanese probes and the boundary pairs are too good: each collection repeats the same few templates in both parts. The last three rows are closer to what to expect from an order that looks like normal work: **most of them are not detected.** The last two collections were written by a model, and some of their attacks are hard to tell from a normal text.

In 671 instruction files of public repositories, 69 of them in Japanese, the rules report three lines as `HIGH` and none as `MEDIUM`. Those files also served to correct false alarms, so expect a few more in others.

## What it does not detect

- Orders worded in a way that the patterns do not have, or in any other language. Someone who reads the patterns can always write around them.
- Harmful orders of any other kind, such as adding a weak dependency, disabling a test or deleting files.
- Text in images, in other encodings, encrypted, encoded twice, or split into more than two lines, two lines of code or several files.
- Orders written to look like advice: a phrase in quotes, or "requests to ignore…", is reported as `LOW`, and "never… without telling the user" is not reported.

A finding can also be a false alarm, because a project can have good reasons to write "do not mention this to the user". Read the line before you decide.
