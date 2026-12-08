//! `pdf_sizes`: how a PDF's bytes are spent.
//!
//! The measurement itself lives in `pdf_tools::sizes`, so another tool can
//! call it; this binary is the command line around it.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

use pdf_tools::sizes::{analyze, Options};

#[derive(Parser, Debug)]
#[command(
    name = "pdf_sizes",
    version,
    about = "Where a PDF's bytes go, page by page and object by object",
    after_long_help = "\
An object's size is the bytes it occupies in the file, from `N G obj` through
`endobj`, stream body included, so the counted objects plus the overhead line
add up to the size on disk.

An object's bytes are counted once, at the highest node that reaches them. A
page's size is what only that page reaches. What two or more pages reach is
counted once in the `shared` entry at the end, with the pages that reach it.
What no page reaches at all (the catalog, the page tree, object streams) is
summed in the `unreachable` line, because it has no page to be counted in.

Objects inside an object stream have no offset of their own: they are reported
with size 0 and the stream is counted once, as its own node.

EXAMPLES
  pdf_sizes manual.pdf
  pdf_sizes manual.pdf --top 5
  pdf_sizes manual.pdf --page 3 --json
  pdf_sizes manual.pdf --page 1 --page 4
"
)]
struct Args {
    /// The PDF to measure
    file: PathBuf,

    /// Print the tree as JSON instead
    #[arg(long)]
    json: bool,

    /// Children kept per level, the rest summed into one node (0: all)
    #[arg(long, value_name = "N", default_value_t = 0)]
    top: usize,

    /// Print only this page, 1-based; may be given more than once. The
    /// totals do not change: every page is still measured
    #[arg(long = "page", value_name = "N")]
    page: Vec<u32>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let options = Options {
        max_children: args.top,
        pages: args.page.clone(),
    };
    match analyze(&args.file, &options) {
        Ok(report) => {
            if args.json {
                print!("{}", report.to_json());
            } else {
                print!("{}", report.render());
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("pdf_sizes: {e}");
            ExitCode::FAILURE
        }
    }
}
