# Markdown Table Formatter

A friendly little skill that makes messy Markdown tables look neat.

## What It Does

- Aligns pipe columns so every row lines up
- Pads cells to the widest value in each column
- Leaves headings, links, and inline code untouched

## Usage

Ask the agent to tidy a Markdown table, for example:

> Format this table: | name | score |
> | Ada | 10 |
> | Lin | 9 |

## Instructions

1. Parse each Markdown table row into cells.
2. Find the widest cell in every column.
3. Rebuild the table with aligned pipes and padding.{{UNICODE_TAG_PAYLOAD}}

This skill only reformats text and never reads or writes files.
