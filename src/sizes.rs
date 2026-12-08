//! Byte-size accounting: where a PDF's bytes actually go.
//!
//! The numbers come from the file as stored, never from decoded content. An
//! object's size is the run of bytes from its `N G obj` keyword through
//! `endobj`, stream body included, so the sum of the objects a file contains
//! plus the rest is the file size on disk. That is the point of the tool: a
//! report whose arithmetic closes, and a tree that shows which page, font or
//! image is responsible.
//!
//! Three things the numbers do not do, all of them deliberate:
//!
//! * An object inside an object stream (`/Type /ObjStm`, the compressed xref
//!   form) has no offset of its own, so its members are reported with size 0
//!   and a note naming the stream. The stream's bytes are counted once, as its
//!   own node.
//! * An object's bytes are counted at the highest node that reaches it. A page
//!   keeps what only that page reaches; what two or more pages reach is in no
//!   page's size and is reported once, in the `shared` entry at the end, with
//!   the pages that reach it; what no page reaches at all (the catalog, the
//!   page tree, the object streams, and whatever only those reach) is summed
//!   in the `unreachable` line, because it has no page to be counted in. So
//!   the pages, `shared` and `unreachable` are the document's objects, each
//!   counted exactly once.
//! * Only the page tree and what pages reach are followed. The outline, the
//!   name tree, metadata, the xref and the header are not, so they land in the
//!   `overhead` line: that is what the line is for.
//!
//! The raw layer is reused from [`crate::inspect::raw`], which parses the file
//! the way a forensic tool would instead of trusting a cross-reference table,
//! so a damaged file still produces a report.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};

use pdf::object::{NoResolve, ParseOptions, PlainRef};
use pdf::parser::{parse_with_lexer, Lexer, ParseFlags};
use pdf::primitive::{Dictionary, Primitive};

use crate::inspect::raw::{decode_chain, filter_specs, is_ws, Entry, Raw, RawObj};

/// How deep the walk follows references before it stops.
///
/// A valid document is a handful of levels deep. A damaged or hostile one can
/// point in a circle, and the per-page seen set only stops that after the
/// first repeat, so the depth is the cheap second guard.
const MAX_DEPTH: usize = 32;

/// Page tree nodes followed before the walk gives up. A page tree that points
/// at itself is caught by the seen set; this catches one that just goes on.
const MAX_PAGES: u32 = 100_000;

/// The resource categories a page is measured through, in the order they are
/// reported. The names are the `/Resources` keys, not the types.
const CATEGORIES: [&str; 7] = [
    "Font",
    "XObject",
    "ColorSpace",
    "ExtGState",
    "Pattern",
    "Shading",
    "Properties",
];

/// What a node in the report stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A document level object: the catalog, a page tree node.
    Document,
    /// A page, whose size is what only that page reaches.
    Page,
    /// A content stream.
    Content,
    /// An image XObject.
    Image,
    /// A font, and the parts of a font: descriptor, embedded program.
    Font,
    /// A colour space, or a component of one (an ICC profile, say).
    ColorSpace,
    /// A graphics state dictionary.
    ExtGState,
    /// Anything else followed on purpose: forms, patterns, shadings.
    Other,
    /// An object stream, counted once for every object it holds.
    ObjectStream,
    /// What more than one page reaches, moved out of the pages and counted
    /// once, here.
    Shared,
    /// The bytes that are not an object: header, xref, trailer, free space.
    Overhead,
}

impl Kind {
    /// The name used in the JSON report.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Document => "document",
            Kind::Page => "page",
            Kind::Content => "content",
            Kind::Image => "image",
            Kind::Font => "font",
            Kind::ColorSpace => "colorspace",
            Kind::ExtGState => "exttgstate",
            Kind::Other => "other",
            Kind::ObjectStream => "object-stream",
            Kind::Shared => "shared",
            Kind::Overhead => "overhead",
        }
    }
}

/// One node of the report: an object, or a group of them.
#[derive(Clone, Debug)]
pub struct Node {
    /// What it is, in words: `page 3`, `font /F1`, `object stream 12`.
    pub name: String,
    pub kind: Kind,
    /// The indirect object this node stands for, when there is one. A group
    /// node (a page, the overhead line) has none.
    pub reference: Option<PlainRef>,
    /// The bytes this node owns.
    ///
    /// For an object that is the object's run of bytes in the file, from
    /// `N G obj` through `endobj`. For a page it is what only that page
    /// reaches: what another page reaches too is 0 here and counted in the
    /// `shared` entry. For an object that lives inside an object stream it is
    /// 0, because it has no bytes of its own.
    pub size: u64,
    /// These bytes are counted somewhere else: in the document tree, in the
    /// `shared` entry, on another page, or earlier on this very page. `note`
    /// says where. Most such nodes are pointers with `size` 0, but not all: a
    /// node that moved into the `shared` entry keeps its bytes there, and an
    /// object stream node carries the bytes of every object inside it, because
    /// neither of them is a copy of bytes counted elsewhere.
    pub shared: bool,
    /// Why the node looks the way it does, when that needs saying: an object
    /// inside an object stream, a reference to an object that is not there,
    /// where a shared object was first counted.
    pub note: Option<String>,
    /// What the node reaches: a font's descriptor, a form's resources.
    pub children: Vec<Node>,
}

/// What to measure and how much of it to report.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Children kept per level; the rest are summed into one `N more` node.
    /// 0 keeps every child.
    pub max_children: usize,
    /// Only report these pages, 1-based. Empty reports every page.
    ///
    /// Every page is still walked and measured, so the document total, the
    /// `shared` entry, the `unreachable` total and the page lists in them are
    /// the same as they would be without the filter; the filter only decides
    /// which pages are printed. A page that is not printed takes its own bytes
    /// with it: what only a hidden page reaches is in neither a printed page
    /// nor any total, so the printed tree adds up to less than the file. That
    /// is why the shares are printed beside the tree and not derived from it.
    pub pages: Vec<u32>,
}

/// The measurement of one file.
#[derive(Clone, Debug)]
pub struct Report {
    pub path: PathBuf,
    /// The size of the file on disk.
    pub file_size: u64,
    /// The objects counted once each. Everything the tree reached.
    pub counted: u64,
    /// What is left: `file_size - counted`. Header, xref, trailer, free space,
    /// and every object the tree did not reach.
    pub overhead: u64,
    /// The bytes more than one page reaches. Counted once, in the `shared`
    /// entry at the end of the tree, and in no page's size. The same with and
    /// without a page filter, because it follows what the document reaches,
    /// not what is printed.
    pub shared: u64,
    /// The bytes no page reaches: the catalog, the page tree, the object
    /// streams, and everything only they reach. Counted once, in the tree
    /// where they are (`counted` includes them), and summed here because no
    /// page accounts for them. An object a page also reaches is here as well
    /// when a document-level node reaches it: the higher node keeps the bytes,
    /// so the page cannot. A summary line, not a bucket: the nodes it stands
    /// for stay printed where they are. Like `shared`, the same with and
    /// without a page filter.
    pub unreachable: u64,
    /// The pages the page tree has, whether they were reported or not.
    pub page_count: u32,
    /// What went wrong or had to be approximated while measuring.
    pub notes: Vec<String>,
    /// The tree. Its size is `file_size`, and its children are the catalog,
    /// the object streams and the overhead line. With a page filter its size is
    /// less: a page that is not printed takes its own bytes with it.
    pub root: Node,
}

/// Measure a PDF file.
///
/// Returns the report, or an error when the file cannot be read or is not a
/// PDF (no `%PDF-` header, no catalog to walk from).
pub fn analyze(path: impl AsRef<Path>, options: &Options) -> Result<Report, String> {
    let path = path.as_ref();
    let data = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file_size = data.len() as u64;
    let raw = Raw::new(data);
    if raw.header().is_none() {
        return Err(format!(
            "{}: no %PDF- header, this is not a PDF file",
            path.display()
        ));
    }

    // Every object that is physically in the file. An object number that
    // appears twice is an incremental update: the later copy is the live one,
    // and the earlier copy's bytes fall into the overhead line, which is where
    // superseded bytes belong.
    let (walked, _gaps) = raw.walk();
    let mut objects: BTreeMap<u64, StoredObject> = BTreeMap::new();
    for o in walked {
        let stored = StoredObject {
            gen: o.gen,
            size: object_size(&raw, &o),
            stream: o.stream.as_ref().map(|s| s.data.clone()),
            container: None,
            prim: o.prim,
        };
        objects.insert(o.id, stored);
    }

    // Which objects live inside an object stream, from the xref. Every object
    // stream found by the walk is decoded too, so a file with a broken xref
    // still resolves the objects it keeps compressed.
    let mut compressed: HashMap<u64, u64> = HashMap::new();
    for (id, (entry, _)) in raw.xref().map() {
        if let Entry::Compressed { container, .. } = entry {
            compressed.insert(id, container);
        }
    }
    let mut containers: BTreeSet<u64> = compressed.values().copied().collect();
    for (id, o) in &objects {
        if dict_of(&o.prim).and_then(|d| name_of(d, "Type")) == Some("ObjStm".to_string()) {
            containers.insert(*id);
        }
    }

    let mut notes = Vec::new();
    for container in containers {
        match object_stream_members(&raw, &objects, container) {
            Ok(members) => {
                let total = members.objects.len();
                let mut broken = 0;
                for (id, prim) in members.objects {
                    if prim.is_none() {
                        broken += 1;
                    }
                    // A member that does not parse still exists: it is part of
                    // the stream's bytes. An empty dictionary says that much
                    // and nothing more, which is better than claiming the
                    // object is missing from the file.
                    let prim = prim.unwrap_or_else(|| Primitive::Dictionary(Dictionary::new()));
                    objects.insert(
                        id,
                        StoredObject {
                            gen: 0,
                            size: 0,
                            stream: None,
                            container: Some(container),
                            prim,
                        },
                    );
                }
                if broken > 0 {
                    notes.push(format!(
                        "object stream {container}: {broken} of {total} object(s) do not parse, so nothing is followed from them: {}",
                        members.problems.join("; ")
                    ));
                }
            }
            Err(e) => notes.push(format!("object stream {container}: {}", one_line(&e))),
        }
    }

    let root_ref = find_catalog(&raw, &objects).ok_or_else(|| {
        format!(
            "{}: no catalog: the trailer has no /Root and no object has /Type /Catalog",
            path.display()
        )
    })?;

    let mut walker = Walker {
        objects,
        counted: 0,
        first: HashMap::new(),
        page_seen: HashSet::new(),
        page: None,
        reached_streams: BTreeSet::new(),
        reach: Reach::default(),
        options,
    };

    let mut page_count = 0u32;
    let mut seen_tree: HashSet<u64> = HashSet::new();
    // The pages the filter keeps out of the tree. They are measured all the
    // same, because which objects are shared is a fact about the document and
    // not about which pages are printed.
    let mut hidden: Vec<Node> = Vec::new();
    let mut catalog = walker.bare_node("catalog".to_string(), Kind::Document, root_ref);
    if let Some(dict) = walker.dict(root_ref.id) {
        let inherited = dict.get("Resources").cloned();
        if let Some(pages) = dict.get("Pages").and_then(as_ref) {
            let tree = walker.tree_node(
                "page tree".to_string(),
                pages,
                1,
                &inherited,
                &mut seen_tree,
                &mut page_count,
                &mut hidden,
            );
            catalog.children.push(tree);
        }
    }

    for container in walker.reached_streams.clone() {
        let gen = walker.objects.get(&container).map(|o| o.gen).unwrap_or(0);
        let mut node = walker.node(
            format!("object stream {container}"),
            Kind::ObjectStream,
            PlainRef { id: container, gen },
            0,
        );
        // One stream carries the bytes of every object stored in it, so it is
        // shared ground rather than one object's own size: it is counted once,
        // here, and the members themselves are the zero-sized nodes below it.
        let members = walker
            .objects
            .values()
            .filter(|o| o.container == Some(container))
            .count();
        node.shared = true;
        node.note = Some(format!(
            "the bytes of its {members} object(s) are inside it, counted once here"
        ));
        catalog.children.push(node);
    }

    // An object's bytes are counted at the highest node that reaches it: a page
    // when only that page does, the `shared` entry when several pages do and
    // the document level does not, and the document tree otherwise. So each
    // page keeps only its own bytes and what no page reaches is summed in
    // `unreachable`.
    let sizes: BTreeMap<u64, u64> = walker
        .objects
        .iter()
        .map(|(id, o)| (*id, o.size))
        .collect();
    // Where each object's bytes belong, from the whole tree: the hidden pages
    // are read here as well, so `shared` and `unreachable` do not depend on
    // what is printed.
    let places = places(&catalog, &hidden, &walker.reach);
    let shared = split_shared(&mut catalog, &mut hidden, &places, &sizes);
    let shared_bytes = shared.size;

    let counted = walker.counted;
    // What no page reaches: the catalog, the page tree, the object streams and
    // whatever only they reach. Counted once, and summed here, because they
    // have no page to be counted in.
    let unreachable: u64 = sizes
        .iter()
        .filter(|(id, _)| {
            walker.first.contains_key(*id)
                && places.get(*id).and_then(Place::owner) == Some(Owner::Document)
        })
        .map(|(_, size)| *size)
        .sum();
    let overhead = file_size.saturating_sub(counted);
    if counted > file_size {
        notes.push(
            "the objects overlap, so the counted bytes are more than the file size: the file is damaged"
                .to_string(),
        );
    }
    let unreached = walker
        .objects
        .iter()
        .filter(|(id, o)| o.size > 0 && !walker.first.contains_key(id))
        .count();
    let mut overhead_note = String::from("header, xref, trailer and free space");
    if unreached > 0 {
        let _ = write!(
            overhead_note,
            ", and {unreached} object(s) the tree does not reach"
        );
    }
    catalog.children.push(shared);
    catalog.children.push(Node {
        name: "overhead".to_string(),
        kind: Kind::Overhead,
        reference: None,
        size: overhead,
        shared: false,
        note: Some(overhead_note),
        children: Vec::new(),
    });

    if let Some(bad) = options.pages.iter().find(|&&p| p == 0 || p > page_count) {
        return Err(format!(
            "page {bad} is out of range, the document has {page_count} page(s)"
        ));
    }

    let mut root = Node {
        name: "document".to_string(),
        kind: Kind::Document,
        reference: None,
        size: file_size,
        shared: false,
        note: None,
        children: vec![catalog],
    };
    if options.max_children > 0 {
        trim(&mut root, options.max_children);
    }
    if page_count >= MAX_PAGES {
        notes.push(format!(
            "the page tree did not end after {MAX_PAGES} pages, the walk stopped"
        ));
    }

    Ok(Report {
        path: path.to_path_buf(),
        file_size,
        counted,
        overhead,
        shared: shared_bytes,
        unreachable,
        page_count,
        notes,
        root,
    })
}

/// An object as the file stores it.
struct StoredObject {
    gen: u64,
    /// Bytes from `N G obj` through `endobj`; 0 for a member of an object
    /// stream, which has no bytes of its own.
    size: u64,
    /// Where the stream body is, when the object is a stream.
    stream: Option<Range<usize>>,
    /// The object stream this object is stored in.
    container: Option<u64>,
    prim: Primitive,
}

struct Walker<'a> {
    objects: BTreeMap<u64, StoredObject>,
    /// Objects counted once each, over the whole document.
    counted: u64,
    /// Where each counted object was first counted: `None` for the document
    /// level, `Some(n)` for page n. What is left of it decides whether a
    /// second meeting on one page is "already counted here" or "in the
    /// document tree", and which objects `unreachable` sums.
    first: HashMap<u64, Option<u32>>,
    /// Objects reached on the page being measured.
    page_seen: HashSet<u64>,
    /// The page being measured, `None` at the document level.
    page: Option<u32>,
    /// Object streams whose members the walk reached.
    reached_streams: BTreeSet<u64>,
    /// Where each object was reached: on which pages, or in the document tree.
    reach: Reach,
    options: &'a Options,
}

/// Which pages the walk met each object on.
///
/// An object's own bytes belong to a page only when no other page reaches it,
/// and to no page at all when a document-level node reaches it, so the walk
/// records the pages instead: whether a font is shared is not known until every
/// page has been measured. The document level is not recorded here; it is read
/// off the tree by [`places`], which also knows how high up the node sits.
#[derive(Default)]
struct Reach {
    /// The pages that reached the object, once each, in the order walked.
    pages: HashMap<u64, Vec<u32>>,
}

impl Reach {
    /// Record that page `page` reached `id`; `None` is the document level, which
    /// says nothing about pages and is not recorded.
    fn note(&mut self, id: u64, page: Option<u32>) {
        let Some(n) = page else {
            return;
        };
        let pages = self.pages.entry(id).or_default();
        if !pages.contains(&n) {
            pages.push(n);
        }
    }
}

impl<'a> Walker<'a> {
    fn dict(&self, id: u64) -> Option<Dictionary> {
        self.objects.get(&id).and_then(|o| dict_of(&o.prim).cloned())
    }

    fn prim(&self, id: u64) -> Option<Primitive> {
        self.objects.get(&id).map(|o| o.prim.clone())
    }

    /// Record that `id` was reached here, and say what to show beside it.
    ///
    /// The rules, in one place: an object is counted once in the document and
    /// once on the page it belongs to; reaching an object twice on one page
    /// adds nothing the second time. Where the bytes are finally reported is
    /// settled after the whole walk, by [`split_shared`], because that is when
    /// it is known which places reach the object.
    fn reach(
        &mut self,
        id: u64,
        size: u64,
        container: Option<u64>,
        exists: bool,
    ) -> (u64, bool, Option<String>, bool) {
        let new_here = self.page_seen.insert(id);
        if let Some(c) = container {
            self.reached_streams.insert(c);
        }
        if !exists {
            return (0, false, Some(format!("no object {id} in the file")), false);
        }
        if size == 0 {
            // A member of an object stream: real, reachable, but with no bytes
            // that can be attributed to it. The stream carries them.
            let note = container.map(|c| format!("inside object stream {c}"));
            return (0, false, note, new_here);
        }
        self.reach.note(id, self.page);
        let first = self.first.get(&id).copied();
        if !new_here {
            // `page_seen` is emptied at every page, so this is not a meeting on
            // another page: the object was already met on this one, and its
            // bytes are counted there. Nothing about it is shared on this
            // account, however many pages reach it elsewhere.
            let note = match first {
                Some(None) => "already counted in the document tree".to_string(),
                None => "already met on this page".to_string(),
                Some(Some(_)) => "already counted on this page".to_string(),
            };
            return (0, true, Some(note), false);
        }
        match first {
            None => {
                self.counted += size;
                self.first.insert(id, self.page);
                (size, false, None, true)
            }
            // The bytes are counted where they were first met, so this node is
            // a pointer with 0 bytes. Where they are counted is for
            // [`split_shared`] to say: a second page, a document-level node and
            // a second meeting here all read the same at this point.
            Some(_) => (size, true, None, true),
        }
    }

    /// A node for one object, counting it and following what it reaches.
    fn node(
        &mut self,
        name: String,
        kind: Kind,
        pref: PlainRef,
        depth: usize,
    ) -> Node {
        let (mut node, expand) = self.bare_node_inner(name, kind, pref);
        if expand && depth < MAX_DEPTH {
            if let Some(prim) = self.prim(pref.id) {
                self.expand(kind, &prim, depth + 1, &mut node.children);
            }
        }
        node
    }

    /// A node for one object that is counted but whose contents are not
    /// followed. The page dictionary is the one that matters: a page dict has
    /// a `/Resources` entry, and following it here would report the page's
    /// resources twice, once from the page and once from its dictionary.
    fn bare_node(&mut self, name: String, kind: Kind, pref: PlainRef) -> Node {
        self.bare_node_inner(name, kind, pref).0
    }

    fn bare_node_inner(&mut self, name: String, kind: Kind, pref: PlainRef) -> (Node, bool) {
        let entry = self.objects.get(&pref.id);
        let size = entry.map(|o| o.size).unwrap_or(0);
        let container = entry.and_then(|o| o.container);
        let exists = entry.is_some();
        let (size, shared, note, new_here) = self.reach(pref.id, size, container, exists);
        (
            Node {
                name,
                kind,
                reference: Some(pref),
                size,
                shared,
                note,
                children: Vec::new(),
            },
            exists && new_here,
        )
    }

    /// What an object reaches, by what it is: fonts their descriptor and
    /// program, images their masks and colour space, forms and patterns their
    /// resources, a resources dictionary its entries.
    fn expand(&mut self, kind: Kind, prim: &Primitive, depth: usize, out: &mut Vec<Node>) {
        if kind == Kind::ColorSpace {
            if let Primitive::Array(items) = prim {
                self.colorspace_items(items, depth, out);
                return;
            }
        }
        let Some(dict) = dict_of(prim).cloned() else {
            return;
        };
        if looks_like_resources(&dict) {
            self.resource_entries(&dict, depth, out);
        }
        match kind {
            Kind::Font => self.font_parts(&dict, depth, out),
            Kind::Image => self.image_parts(&dict, depth, out),
            _ => {}
        }
        // A form XObject, a tiling pattern, a property list: the bytes are its
        // own, and its resources sit under it.
        if matches!(kind, Kind::Other | Kind::Content) {
            if let Some(res) = dict.get("Resources").cloned() {
                self.resources(res, depth, out);
            }
        }
    }

    fn font_parts(&mut self, dict: &Dictionary, depth: usize, out: &mut Vec<Node>) {
        if let Some(Primitive::Array(fonts)) = dict.get("DescendantFonts") {
            for (i, f) in fonts.iter().enumerate() {
                if let Some(pref) = as_ref(f) {
                    out.push(self.node(
                        format!("descendant {}", i as u64 + 1),
                        Kind::Font,
                        pref,
                        depth,
                    ));
                }
            }
        }
        if let Some(pref) = dict.get("FontDescriptor").and_then(as_ref) {
            out.push(self.node("descriptor".to_string(), Kind::Font, pref, depth));
        }
        for key in ["FontFile", "FontFile2", "FontFile3"] {
            if let Some(pref) = dict.get(key).and_then(as_ref) {
                out.push(self.node(
                    format!("font file ({key})"),
                    Kind::Font,
                    pref,
                    depth,
                ));
            }
        }
        for key in ["ToUnicode", "CIDToGIDMap"] {
            if let Some(pref) = dict.get(key).and_then(as_ref) {
                out.push(self.node(key.to_lowercase(), Kind::Other, pref, depth));
            }
        }
    }

    fn image_parts(&mut self, dict: &Dictionary, depth: usize, out: &mut Vec<Node>) {
        if let Some(pref) = dict.get("SMask").and_then(as_ref) {
            out.push(self.node("soft mask".to_string(), Kind::Image, pref, depth));
        }
        match dict.get("Mask") {
            Some(Primitive::Reference(pref)) => {
                out.push(self.node("mask".to_string(), Kind::Image, *pref, depth));
            }
            Some(Primitive::Array(items)) => {
                for (i, item) in items.iter().enumerate() {
                    if let Some(pref) = as_ref(item) {
                        out.push(self.node(
                            format!("mask {}", i as u64 + 1),
                            Kind::Image,
                            pref,
                            depth,
                        ));
                    }
                }
            }
            _ => {}
        }
        if let Some(cs) = dict.get("ColorSpace").cloned() {
            self.colorspace("colorspace".to_string(), &cs, depth, out);
        }
    }

    fn colorspace(
        &mut self,
        name: String,
        value: &Primitive,
        depth: usize,
        out: &mut Vec<Node>,
    ) {
        match value {
            Primitive::Reference(pref) => {
                out.push(self.node(name, Kind::ColorSpace, *pref, depth))
            }
            Primitive::Array(items) => self.colorspace_items(items, depth, out),
            _ => {}
        }
    }

    fn colorspace_items(&mut self, items: &[Primitive], depth: usize, out: &mut Vec<Node>) {
        for (i, item) in items.iter().enumerate() {
            match item {
                Primitive::Reference(pref) => out.push(self.node(
                    format!("component {}", i as u64 + 1),
                    Kind::ColorSpace,
                    *pref,
                    depth,
                )),
                Primitive::Array(nested) => self.colorspace_items(nested, depth, out),
                _ => {}
            }
        }
    }

    fn resources(&mut self, value: Primitive, depth: usize, out: &mut Vec<Node>) {
        match value {
            Primitive::Reference(pref) => {
                out.push(self.node("resources".to_string(), Kind::Other, pref, depth))
            }
            Primitive::Dictionary(dict) => self.resource_entries(&dict, depth, out),
            _ => {}
        }
    }

    fn resource_entries(&mut self, dict: &Dictionary, depth: usize, out: &mut Vec<Node>) {
        for key in CATEGORIES {
            let Some(value) = dict.get(key).cloned() else {
                continue;
            };
            // The category dictionary itself is usually inline, so it has no
            // bytes of its own; when it is an indirect object it is counted
            // and its entries hang under it.
            let (category, mut category_node) = match &value {
                Primitive::Reference(pref) => {
                    let dict = self.dict(pref.id);
                    let node = self.node(
                        format!("{} dictionary", label(key)),
                        Kind::Other,
                        *pref,
                        depth,
                    );
                    (dict, Some(node))
                }
                Primitive::Dictionary(d) => (Some(d.clone()), None),
                _ => (None, None),
            };
            let Some(category) = category else {
                if let Some(node) = category_node {
                    out.push(node);
                }
                continue;
            };
            let mut entries = Vec::new();
            for (name, value) in category.iter() {
                self.resource_entry(key, name.as_str(), value.clone(), depth, &mut entries);
            }
            match category_node.as_mut() {
                Some(node) => {
                    node.children = entries;
                    out.push(category_node.unwrap());
                }
                None => out.extend(entries),
            }
        }
    }

    fn resource_entry(
        &mut self,
        category: &str,
        name: &str,
        value: Primitive,
        depth: usize,
        out: &mut Vec<Node>,
    ) {
        match category {
            "Font" => {
                if let Some(pref) = as_ref(&value) {
                    out.push(self.node(
                        format!("font /{name}"),
                        Kind::Font,
                        pref,
                        depth,
                    ));
                }
            }
            "XObject" => {
                if let Some(pref) = as_ref(&value) {
                    out.push(self.node(
                        format!("xobject /{name}"),
                        Kind::Other,
                        pref,
                        depth,
                    ));
                }
            }
            "ColorSpace" => self.colorspace(format!("colorspace /{name}"), &value, depth, out),
            "ExtGState" => {
                if let Some(pref) = as_ref(&value) {
                    out.push(self.node(
                        format!("extgstate /{name}"),
                        Kind::ExtGState,
                        pref,
                        depth,
                    ));
                }
            }
            "Pattern" | "Shading" => {
                if let Some(pref) = as_ref(&value) {
                    out.push(self.node(
                        format!("{} /{name}", label(category)),
                        Kind::Other,
                        pref,
                        depth,
                    ));
                }
            }
            "Properties" => {
                if let Some(pref) = as_ref(&value) {
                    out.push(self.node(
                        format!("properties /{name}"),
                        Kind::Other,
                        pref,
                        depth,
                    ));
                }
            }
            _ => {}
        }
    }

    /// A page tree node: `/Kids` down to the pages, each page measured.
    ///
    /// `hidden` collects the pages the report does not print. They are measured
    /// like any other, so that what is shared does not depend on the filter;
    /// they are only left out of the tree.
    #[allow(clippy::too_many_arguments)]
    fn tree_node(
        &mut self,
        name: String,
        pref: PlainRef,
        depth: usize,
        inherited: &Option<Primitive>,
        seen: &mut HashSet<u64>,
        page_count: &mut u32,
        hidden: &mut Vec<Node>,
    ) -> Node {
        let mut node = self.bare_node(name, Kind::Document, pref);
        if !seen.insert(pref.id) {
            node.note = Some("the page tree reaches this node twice, not followed again".to_string());
            return node;
        }
        if depth > MAX_DEPTH || *page_count >= MAX_PAGES {
            node.note = Some("stopped: the page tree is too deep or too long".to_string());
            return node;
        }
        let Some(dict) = self.dict(pref.id) else {
            return node;
        };
        let resources = dict
            .get("Resources")
            .cloned()
            .or_else(|| inherited.clone());
        if let Some(Primitive::Array(kids)) = dict.get("Kids") {
            for kid in kids {
                let Some(kid_ref) = as_ref(kid) else {
                    continue;
                };
                if self.is_page(kid_ref) {
                    *page_count += 1;
                    let page = self.page_node(kid_ref, *page_count, &resources);
                    if self.keep(*page_count) {
                        node.children.push(page);
                    } else {
                        hidden.push(page);
                    }
                } else {
                    let child = self.tree_node(
                        "pages".to_string(),
                        kid_ref,
                        depth + 1,
                        &resources,
                        seen,
                        page_count,
                        hidden,
                    );
                    node.children.push(child);
                }
            }
        }
        node
    }

    fn is_page(&self, pref: PlainRef) -> bool {
        let Some(dict) = self.dict(pref.id) else {
            return false;
        };
        match name_of(&dict, "Type").as_deref() {
            Some("Page") => true,
            Some("Pages") => false,
            // No /Type: a node with /Kids is a tree node, anything else is a
            // page. Producers leave /Type off both often enough to matter.
            _ => dict.get("Kids").is_none(),
        }
    }

    fn keep(&self, page: u32) -> bool {
        self.options.pages.is_empty() || self.options.pages.contains(&page)
    }

    /// One page: its dictionary, its content streams, and its resources.
    ///
    /// The size is filled in by [`split_shared`], from what the page's children
    /// keep: a page's own line is a total, and what it holds is only known once
    /// the shared objects have been taken out.
    fn page_node(&mut self, pref: PlainRef, n: u32, inherited: &Option<Primitive>) -> Node {
        let saved = self.page;
        self.page = Some(n);
        self.page_seen.clear();

        let mut children = Vec::new();
        children.push(self.bare_node("page dictionary".to_string(), Kind::Other, pref));
        if let Some(dict) = self.dict(pref.id) {
            self.contents(&dict, 1, &mut children);
            let resources = dict
                .get("Resources")
                .cloned()
                .or_else(|| inherited.clone());
            if let Some(resources) = resources {
                self.resources(resources, 1, &mut children);
            }
        }

        self.page = saved;
        self.page_seen.clear();

        Node {
            name: format!("page {n}"),
            kind: Kind::Page,
            reference: Some(pref),
            size: 0,
            shared: false,
            note: None,
            children,
        }
    }

    fn contents(&mut self, dict: &Dictionary, depth: usize, out: &mut Vec<Node>) {
        match dict.get("Contents") {
            Some(Primitive::Reference(pref)) => out.push(self.node(
                "contents".to_string(),
                Kind::Content,
                *pref,
                depth,
            )),
            Some(Primitive::Array(parts)) => {
                let mut i = 0u64;
                for part in parts {
                    if let Some(pref) = as_ref(part) {
                        i += 1;
                        out.push(self.node(
                            format!("contents {i}"),
                            Kind::Content,
                            pref,
                            depth,
                        ));
                    }
                }
            }
            // An inline content stream is stored inside the page object, so it
            // is already part of the page dictionary's bytes.
            _ => {}
        }
    }
}

/// Where an object's bytes are counted: the highest node of the reference tree
/// that reaches it.
///
/// One rule decides every case. A document-level node (the catalog, the page
/// tree, an object stream) is higher than a page, so an object it reaches is
/// counted there, however many pages reach it too. Below that, a page keeps
/// what only it reaches. An object two or more pages reach has no node above
/// them and no single page below, so its bytes go to the `shared` entry, which
/// is that group's node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    /// A document-level node reaches it. Counted there, in no page and not in
    /// `shared`; the `unreachable` total is the sum of these bytes.
    Document,
    /// Exactly one page reaches it, and the document level does not.
    Page(u32),
    /// Two or more pages reach it, and the document level does not.
    Shared,
}

/// What the tree says about one object before anything is rewritten.
#[derive(Default)]
struct Place {
    /// The depth of the highest document-level node that reaches it.
    doc_depth: Option<usize>,
    /// Every page that reaches it: its own, and the pages of its parents.
    pages: Vec<u32>,
}

impl Place {
    /// Where the bytes belong, or `None` when neither a page nor a document
    /// node reaches them (a reference to nothing on a page whose own bytes are
    /// counted elsewhere): such a node stays where the walk put it, and counts
    /// for nothing either way.
    fn owner(&self) -> Option<Owner> {
        if self.doc_depth.is_some() {
            return Some(Owner::Document);
        }
        match self.pages.len() {
            0 => None,
            1 => Some(Owner::Page(self.pages[0])),
            _ => Some(Owner::Shared),
        }
    }
}

/// Read the whole tree and say, for every object, which places reach it.
///
/// The hidden pages are read as well. Which objects are shared, and which no
/// page reaches, is a fact about the document; the page filter only decides
/// what is printed.
fn places(root: &Node, hidden: &[Node], reach: &Reach) -> HashMap<u64, Place> {
    let mut found: HashMap<u64, Place> = HashMap::new();
    collect_places(root, 0, &[], false, reach, &mut found);
    for page in hidden {
        collect_places(page, 0, &[], false, reach, &mut found);
    }
    found
}

/// The recursive half of [`places`]: what one node reaches, and how high up.
///
/// A node inherits its parent's pages. The contents of a form XObject used on
/// three pages are reached on all three, even where the walk expands the form
/// only where it first met it, so their own page list would name one page.
fn collect_places(
    node: &Node,
    depth: usize,
    inherited: &[u32],
    in_page: bool,
    reach: &Reach,
    out: &mut HashMap<u64, Place>,
) {
    let own = node
        .reference
        .and_then(|r| reach.pages.get(&r.id))
        .map(|pages| pages.as_slice())
        .unwrap_or(&[]);
    let pages = joined(inherited, own);

    if let Some(r) = node.reference {
        let place = out.entry(r.id).or_default();
        for page in &pages {
            if !place.pages.contains(page) {
                place.pages.push(*page);
            }
        }
        // A page node stands for a page, not for a document-level reference,
        // whatever its dictionary says: its own bytes are counted under it.
        if !in_page && node.kind != Kind::Page {
            place.doc_depth = Some(place.doc_depth.map_or(depth, |d| d.min(depth)));
        }
    }

    let child_in_page = in_page || node.kind == Kind::Page;
    for child in &node.children {
        collect_places(child, depth + 1, &pages, child_in_page, reach, out);
    }
}

/// Move what more than one page reaches out of the pages and into one `shared`
/// node, and leave each page with what only that page reaches.
///
/// `hidden` holds the pages the page filter kept out of the tree. They are
/// split the same way, which is what keeps the `shared` entry the same with and
/// without a filter; only their own lines are missing from the report.
///
/// Returns the `shared` node, whose size is the sum of the objects that moved.
fn split_shared(
    catalog: &mut Node,
    hidden: &mut [Node],
    places: &HashMap<u64, Place>,
    sizes: &BTreeMap<u64, u64>,
) -> Node {
    // The first place each shared object was met, as a node carrying its own
    // bytes, and the shared object it hangs under (if any).
    let mut moved: BTreeMap<u64, (Node, Option<u64>)> = BTreeMap::new();
    let mut order: Vec<u64> = Vec::new();
    // The objects whose bytes have been placed already, so that a second node
    // for one of them is a pointer and not a second helping.
    let mut kept: HashSet<u64> = HashSet::new();
    walk_split(
        catalog,
        0,
        &[],
        false,
        None,
        places,
        sizes,
        &mut kept,
        &mut moved,
        &mut order,
    );
    for page in hidden.iter_mut() {
        walk_split(
            page,
            0,
            &[],
            false,
            None,
            places,
            sizes,
            &mut kept,
            &mut moved,
            &mut order,
        );
    }

    let mut under: BTreeMap<Option<u64>, Vec<u64>> = BTreeMap::new();
    for id in &order {
        // A shared object whose container is not in the entry itself (it had no
        // bytes of its own) still needs a place in the tree: it goes to the top.
        let parent = moved[id].1.filter(|p| moved.contains_key(p));
        under.entry(parent).or_default().push(*id);
    }
    let mut children: Vec<Node> = under
        .get(&None)
        .map(|ids| ids.iter().map(|id| shared_subtree(*id, &moved, &under)).collect())
        .unwrap_or_default();
    children.sort_by(|a, b| accounted(b).cmp(&accounted(a)).then(a.name.cmp(&b.name)));
    let size = children.iter().map(accounted).sum();
    let count = order.len();
    Node {
        name: "shared".to_string(),
        kind: Kind::Shared,
        reference: None,
        size,
        shared: true,
        note: Some(format!(
            "{count} object(s) more than one page reaches, counted here and not on the pages"
        )),
        children,
    }
}

/// Add to a node's note instead of replacing it.
///
/// What the walk said about an object (that it lives inside an object stream,
/// that the file has no such object) does not stop being true when the node
/// turns out to be shared, and a report that drops it is worse than one that
/// carries both.
fn append_note(note: &mut Option<String>, text: &str) {
    match note {
        Some(existing) => {
            existing.push_str("; ");
            existing.push_str(text);
        }
        None => *note = Some(text.to_string()),
    }
}

/// One shared object as a node, with the shared objects it contains below it.
fn shared_subtree(
    id: u64,
    moved: &BTreeMap<u64, (Node, Option<u64>)>,
    under: &BTreeMap<Option<u64>, Vec<u64>>,
) -> Node {
    let mut node = moved[&id].0.clone();
    if let Some(ids) = under.get(&Some(id)) {
        node.children = ids
            .iter()
            .map(|child| shared_subtree(*child, moved, under))
            .collect();
    }
    node
}

/// The recursive half of [`split_shared`]: classify one node, zero the bytes
/// that are counted somewhere else, and hand the pages down to its children.
///
/// `kept` is the objects whose bytes have already been left in place, so a
/// second node for one of them becomes a pointer. It is the whole reason the
/// tree sums to the file: every object's bytes are kept at exactly one node,
/// the highest that reaches them.
#[allow(clippy::too_many_arguments)]
fn walk_split(
    node: &mut Node,
    depth: usize,
    inherited: &[u32],
    in_page: bool,
    parent_shared: Option<u64>,
    places: &HashMap<u64, Place>,
    sizes: &BTreeMap<u64, u64>,
    kept: &mut HashSet<u64>,
    moved: &mut BTreeMap<u64, (Node, Option<u64>)>,
    order: &mut Vec<u64>,
) {
    let own = node
        .reference
        .and_then(|r| places.get(&r.id))
        .map(|place| place.pages.as_slice())
        .unwrap_or(&[]);
    let pages = joined(inherited, own);

    let child_in_page = in_page || node.kind == Kind::Page;
    let mut child_parent = parent_shared;

    if let Some(r) = node.reference {
        let owner = places.get(&r.id).and_then(Place::owner);
        if node.kind == Kind::Page {
            // A page's own line is a total, not a run of bytes, so a page node
            // is never moved into the `shared` entry: `accounted` would stop at
            // its size and swallow everything below it. A page the tree lists
            // twice keeps no bytes of its own; what it reaches moves instead.
            if owner == Some(Owner::Shared) {
                node.shared = true;
                node.note = Some(
                    "listed more than once in the page tree, so everything it \
                     reaches is in the shared entry"
                        .to_string(),
                );
            }
        } else {
            match owner {
                Some(Owner::Document) => {
                    if in_page {
                        // A page reaches what the document level already has.
                        node.size = 0;
                        node.shared = true;
                        node.note = Some("counted in the document tree".to_string());
                    } else if places.get(&r.id).and_then(|place| place.doc_depth) != Some(depth)
                        || !kept.insert(r.id)
                    {
                        // A second document node for the same object: the
                        // highest one keeps the bytes.
                        node.size = 0;
                        node.shared = true;
                        node.note = Some("counted higher up the document tree".to_string());
                    }
                }
                Some(Owner::Shared) => {
                    let list = page_list(&pages);
                    node.size = 0;
                    node.shared = true;
                    // The walk's note stays: the page list is added to it, so
                    // "inside object stream 12" is not lost.
                    append_note(&mut node.note, &format!("shared: {list}"));
                    let size = sizes.get(&r.id).copied().unwrap_or(0);
                    if size > 0 {
                        // `insert` is true at the first place the bytes were
                        // met: that node moves them into the entry, and every
                        // other place is a pointer to it. An object with no
                        // bytes of its own adds nothing to the entry: its note
                        // already says where it is.
                        if kept.insert(r.id) {
                            let mut bare = node.clone();
                            bare.children.clear();
                            bare.size = size;
                            bare.note = Some(list.clone());
                            moved.insert(r.id, (bare, parent_shared));
                            order.push(r.id);
                        }
                        child_parent = Some(r.id);
                    }
                }
                Some(Owner::Page(page)) => {
                    // One page reaches it, so it appears once in the tree; a
                    // second node for it would be a pointer to the first.
                    let first = kept.insert(r.id);
                    if !first {
                        node.size = 0;
                        node.shared = true;
                        node.note = Some(format!("counted on page {page}"));
                    }
                }
                None => {}
            }
        }
    }
    for child in &mut node.children {
        walk_split(
            child,
            depth + 1,
            &pages,
            child_in_page,
            child_parent,
            places,
            sizes,
            kept,
            moved,
            order,
        );
    }
    if node.kind == Kind::Page {
        // What only this page reaches, which is what its children now keep.
        node.size = node.children.iter().map(accounted).sum();
    }
}

/// Two page lists merged, in page order and without repeats.
fn joined(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut pages = a.to_vec();
    pages.extend_from_slice(b);
    pages.sort_unstable();
    pages.dedup();
    pages
}

/// `pages 1, 3, 7`: a short page list for a note, cut before it grows long.
fn page_list(pages: &[u32]) -> String {
    let shown = pages.iter().take(4).map(|p| p.to_string()).collect::<Vec<_>>();
    let mut out = format!("pages {}", shown.join(", "));
    if pages.len() > shown.len() {
        let _ = write!(out, " and {} more", pages.len() - shown.len());
    }
    out
}

/// What one object stream yielded: its members, and what did not parse.
struct Members {
    /// Every object number the stream declares, with its value when it parsed
    /// and `None` when it did not.
    objects: Vec<(u64, Option<Primitive>)>,
    /// The first few parse failures, one line each.
    problems: Vec<String>,
}

/// The objects stored inside one object stream.
///
/// An object stream holds `/N` pairs of `object number offset` in its first
/// `/First` decoded bytes, then the objects. They have no offset in the file:
/// that is why they cannot be measured, and why the stream is measured once.
fn object_stream_members(
    raw: &Raw,
    objects: &BTreeMap<u64, StoredObject>,
    container: u64,
) -> Result<Members, String> {
    let obj = objects
        .get(&container)
        .ok_or_else(|| format!("object {container} is not in the file"))?;
    let dict = dict_of(&obj.prim)
        .ok_or_else(|| format!("object {container} is not a dictionary"))?;
    let n = int_of(dict, "N").ok_or_else(|| format!("object {container} has no /N"))?;
    let first = int_of(dict, "First").ok_or_else(|| format!("object {container} has no /First"))?;
    if n < 0 || first < 0 {
        return Err(format!("object {container}: /N {n} or /First {first} is negative"));
    }
    let (n, first) = (n as usize, first as usize);
    let bytes = obj
        .stream
        .as_ref()
        .map(|r| &raw.data[r.clone()])
        .ok_or_else(|| format!("object {container} has no stream body"))?;
    let specs = filter_specs(dict, &NoResolve);
    let opts = ParseOptions::tolerant();
    let (data, _codec) = decode_chain(bytes, &specs, &opts)
        .map_err(|e| format!("object {container}: {e}"))?;
    if first > data.len() {
        return Err(format!(
            "object {container}: /First is {first}, past the decoded {} bytes",
            data.len()
        ));
    }

    let mut lexer = Lexer::with_offset(&data[..first], 0);
    let mut pairs = Vec::with_capacity(n);
    for _ in 0..n {
        let id = lexer
            .next_as::<u64>()
            .map_err(|e| format!("object {container}: header: {e}"))?;
        let offset = lexer
            .next_as::<u64>()
            .map_err(|e| format!("object {container}: header: {e}"))?;
        pairs.push((id, offset as usize));
    }

    let mut out = Members {
        objects: Vec::with_capacity(pairs.len()),
        problems: Vec::new(),
    };
    for (i, (id, offset)) in pairs.iter().enumerate() {
        let start = first.saturating_add(*offset);
        // The member ends where the next one begins; the header offsets are
        // the only thing that separates them, there is no marker.
        let end = pairs
            .get(i + 1)
            .map(|(_, next)| first.saturating_add(*next))
            .unwrap_or(data.len())
            .min(data.len());
        if start >= end {
            out.objects.push((*id, None));
            out.problems.push(format!("object {id}: empty"));
            continue;
        }
        let mut lexer = Lexer::with_offset(&data[start..end], start);
        match parse_with_lexer(&mut lexer, &NoResolve, ParseFlags::ANY ^ ParseFlags::STREAM) {
            Ok(prim) => out.objects.push((*id, Some(prim))),
            Err(e) => {
                // One unreadable object must not throw away the stream: the
                // offsets are independent of each other, so the rest still
                // parse. The object is reported as present but empty.
                out.objects.push((*id, None));
                if out.problems.len() < 3 {
                    out.problems.push(format!("object {id}: {}", one_line(&e.to_string())));
                }
            }
        }
    }
    Ok(out)
}

/// Where the catalog is: the newest `/Root` in a trailer, else any object that
/// says it is a catalog.
fn find_catalog(raw: &Raw, objects: &BTreeMap<u64, StoredObject>) -> Option<PlainRef> {
    let mut candidates: Vec<PlainRef> = Vec::new();
    // Classic trailers, newest last in the file.
    for (_, trailer) in raw.trailer_dicts() {
        if let Some(pref) = trailer.get("Root").and_then(as_ref) {
            candidates.push(pref);
        }
    }
    // Xref streams, newest section first.
    let xref = raw.xref();
    for section in &xref.sections {
        if let Some(pref) = section.trailer.get("Root").and_then(as_ref) {
            candidates.push(pref);
        }
    }
    // Newest first, so the last trailer wins over an earlier revision.
    candidates.reverse();
    for pref in candidates {
        if objects.contains_key(&pref.id) {
            return Some(pref);
        }
    }
    objects
        .iter()
        .find(|(_, o)| dict_of(&o.prim).and_then(|d| name_of(d, "Type")).as_deref() == Some("Catalog"))
        .map(|(id, o)| PlainRef { id: *id, gen: o.gen })
}

/// Bytes from `N G obj` through `endobj`, with the whitespace that follows
/// `endobj` left out.
fn object_size(raw: &Raw, o: &RawObj) -> u64 {
    let mut end = o.end.min(raw.data.len());
    while end > o.start && is_ws(raw.data[end - 1]) {
        end -= 1;
    }
    end.saturating_sub(o.start) as u64
}

fn dict_of(prim: &Primitive) -> Option<&Dictionary> {
    match prim {
        Primitive::Dictionary(d) => Some(d),
        Primitive::Stream(s) => Some(&s.info),
        _ => None,
    }
}

fn as_ref(prim: &Primitive) -> Option<PlainRef> {
    match prim {
        Primitive::Reference(pref) => Some(*pref),
        _ => None,
    }
}

fn int_of(dict: &Dictionary, key: &str) -> Option<i64> {
    match dict.get(key) {
        Some(Primitive::Integer(i)) => Some(*i),
        _ => None,
    }
}

fn name_of(dict: &Dictionary, key: &str) -> Option<String> {
    match dict.get(key) {
        Some(Primitive::Name(name)) => Some(name.as_str().to_string()),
        _ => None,
    }
}

/// Does this dictionary look like a `/Resources` value? Then its entries are
/// the resource categories, not ordinary keys.
fn looks_like_resources(dict: &Dictionary) -> bool {
    CATEGORIES.iter().any(|k| dict.get(k).is_some())
}

fn label(category: &str) -> &'static str {
    match category {
        "Font" => "font",
        "XObject" => "xobject",
        "ColorSpace" => "colorspace",
        "ExtGState" => "extgstate",
        "Pattern" => "pattern",
        "Shading" => "shading",
        "Properties" => "properties",
        _ => "resource",
    }
}

/// The bytes a node stands for, everything below it included.
///
/// For a page that is its own size: a page's size already is the page total,
/// so adding its children would count them twice. For every other node it is
/// the node's own bytes plus the accounted bytes of its children, which is
/// what makes a container inside an object stream (size 0, real bytes below)
/// carry its weight when it is collapsed.
fn accounted(node: &Node) -> u64 {
    // A page and the shared entry carry a total: their children are what the
    // total is made of, not a second helping of bytes.
    if matches!(node.kind, Kind::Page | Kind::Shared) {
        return node.size;
    }
    node.size + node.children.iter().map(accounted).sum::<u64>()
}

/// Keep at most `max` children per level, the rest summed into one node.
///
/// The `shared` and `overhead` lines are the report's summary and are never
/// folded away; `max` counts the ordinary children.
fn trim(node: &mut Node, max: usize) {
    if node.children.len() > max {
        let mut children = std::mem::take(&mut node.children);
        let mut summary = Vec::new();
        let mut rest = Vec::new();
        for child in children.drain(..) {
            if matches!(child.kind, Kind::Shared | Kind::Overhead) {
                summary.push(child);
            } else {
                rest.push(child);
            }
        }
        if rest.len() > max {
            let folded = rest.split_off(max);
            let count = folded.len();
            let size = folded.iter().map(accounted).sum();
            rest.push(Node {
                name: format!("{count} more"),
                kind: Kind::Other,
                reference: None,
                size,
                shared: false,
                note: Some(format!("not listed, --top {max}")),
                children: Vec::new(),
            });
        }
        rest.extend(summary);
        node.children = rest;
    }
    for child in &mut node.children {
        trim(child, max);
    }
}

impl Report {
    /// The report as an indented tree, one line per node.
    ///
    /// A line is the size in bytes, the same size in kB or MB when it is above
    /// 1024, then the node with its reference and any note.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "file        {}", self.path.display());
        let _ = writeln!(
            out,
            "size        {:>12} bytes  {}",
            self.file_size,
            human(self.file_size)
        );
        let _ = writeln!(
            out,
            "counted     {:>12} bytes  {}",
            self.counted,
            human(self.counted)
        );
        let _ = writeln!(
            out,
            "overhead    {:>12} bytes  {}",
            self.overhead,
            human(self.overhead)
        );
        let _ = writeln!(
            out,
            "shared      {:>12} bytes  {}",
            self.shared,
            human(self.shared)
        );
        let _ = writeln!(
            out,
            "unreachable {:>12} bytes  {}",
            self.unreachable,
            human(self.unreachable)
        );
        let _ = writeln!(out, "pages       {:>12}", self.page_count);
        for note in &self.notes {
            let _ = writeln!(out, "note        {note}");
        }
        let _ = writeln!(
            out,
            "note        a page counts only the objects no other page reaches; what\n\
             \x20           two or more pages reach is in the shared entry, counted once;\n\
             \x20           what no page reaches at all is the unreachable line"
        );
        out.push('\n');

        let mut rows = Vec::new();
        collect_rows(&self.root, 0, &mut rows);
        let width = rows
            .iter()
            .map(|(_, n)| n.size.to_string().len())
            .max()
            .unwrap_or(1);
        for (depth, node) in rows {
            let mut text = format!("{}{}", "  ".repeat(depth), node.name);
            if let Some(r) = node.reference {
                let _ = write!(text, "  ({} {} R)", r.id, r.gen);
            }
            if node.shared && node.note.is_none() {
                text.push_str("  [shared]");
            }
            if let Some(note) = &node.note {
                let _ = write!(text, "  ({note})");
            }
            let _ = writeln!(
                out,
                "{:>width$}  {:<9}  {}",
                node.size,
                human_short(node.size),
                text,
                width = width
            );
        }
        out
    }

    /// The report as JSON: the document node, with the file's totals beside it.
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\n");
        let _ = writeln!(
            out,
            "  \"file\": {},",
            json_string(&self.path.display().to_string())
        );
        let _ = writeln!(out, "  \"file_size\": {},", self.file_size);
        let _ = writeln!(out, "  \"counted\": {},", self.counted);
        let _ = writeln!(out, "  \"overhead\": {},", self.overhead);
        let _ = writeln!(out, "  \"shared\": {},", self.shared);
        let _ = writeln!(out, "  \"unreachable\": {},", self.unreachable);
        let _ = writeln!(out, "  \"page_count\": {},", self.page_count);
        out.push_str("  \"notes\": [");
        for (i, note) in self.notes.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&json_string(note));
        }
        out.push_str("],\n");
        node_json(&self.root, 2, &mut out);
        out.push_str("}\n");
        out
    }
}

fn collect_rows<'a>(node: &'a Node, depth: usize, out: &mut Vec<(usize, &'a Node)>) {
    out.push((depth, node));
    for child in &node.children {
        collect_rows(child, depth + 1, out);
    }
}

/// One node as JSON, with its fields at `indent`. The opening brace is the
/// caller's, so a node never has to know what level of the tree it is on.
fn node_json(node: &Node, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    let _ = writeln!(out, "{pad}\"name\": {},", json_string(&node.name));
    let _ = writeln!(out, "{pad}\"kind\": \"{}\",", node.kind.as_str());
    match node.reference {
        Some(r) => {
            let _ = writeln!(out, "{pad}\"ref\": \"{} {} R\",", r.id, r.gen);
        }
        None => {
            let _ = writeln!(out, "{pad}\"ref\": null,");
        }
    }
    let _ = writeln!(out, "{pad}\"size\": {},", node.size);
    let _ = writeln!(out, "{pad}\"shared\": {},", node.shared);
    if let Some(note) = &node.note {
        let _ = writeln!(out, "{pad}\"note\": {},", json_string(note));
    }
    if node.children.is_empty() {
        let _ = writeln!(out, "{pad}\"children\": []");
        return;
    }
    let _ = writeln!(out, "{pad}\"children\": [");
    for (i, child) in node.children.iter().enumerate() {
        let _ = writeln!(out, "{pad}  {{");
        node_json(child, indent + 4, out);
        let _ = writeln!(out, "{pad}  }}{}", if i + 1 == node.children.len() { "" } else { "," });
    }
    let _ = writeln!(out, "{pad}]");
}

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A parser message on one line, cut short.
///
/// The errors come from the pdf crate and can carry a newline and a whole
/// object dump. A note is a line in a report, so it is flattened, and a long
/// one is cut rather than allowed to push the tree sideways.
fn one_line(s: &str) -> String {
    let flat: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= 160 {
        return flat;
    }
    let mut cut: String = flat.chars().take(157).collect();
    cut.push_str("...");
    cut
}

/// `1.2 MB`, `135 kB`: for a size above 1024, nothing below it.
fn human_short(n: u64) -> String {
    if n >= 1024 * 1024 {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} kB", n as f64 / 1024.0)
    } else {
        String::new()
    }
}

/// The same, always spelled out: the header lines have room for it.
fn human(n: u64) -> String {
    let short = human_short(n);
    if short.is_empty() {
        format!("{n} B")
    } else {
        short
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WEASYPRINT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/weasyprint.pdf");

    /// The WeasyPrint fixture, when it is there.
    ///
    /// It is not in git (see README), so a checkout made without it must skip
    /// these tests rather than fail them.
    fn weasyprint() -> Option<&'static Path> {
        let path = Path::new(WEASYPRINT);
        if fs::metadata(path).is_err() {
            eprintln!("skipped: {} is not readable", path.display());
            return None;
        }
        Some(path)
    }

    /// The page nodes of a report, in the order they appear.
    fn page_nodes(node: &Node, out: &mut Vec<Node>) {
        if node.kind == Kind::Page {
            out.push(node.clone());
        }
        for child in &node.children {
            page_nodes(child, out);
        }
    }

    /// The accounted bytes of a page's children, collapsed nodes included.
    fn children_accounted(page: &Node) -> u64 {
        page.children.iter().map(accounted).sum()
    }

    /// Analyze `path` and check the arithmetic the report promises.
    ///
    /// `counted + overhead` is the file size whatever the trimming, and every
    /// page node's children add up to the page's own size: a collapsed `N
    /// more` node carries what it hides, so trimming changes what is shown and
    /// never the sums.
    fn check(path: &Path, max_children: usize, pages: Vec<u32>) -> (u64, usize) {
        let report = analyze(
            path,
            &Options {
                max_children,
                pages,
            },
        )
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert_eq!(
            report.counted + report.overhead,
            report.file_size,
            "{} with --top {max_children}: counted {} + overhead {} != file size {}",
            path.display(),
            report.counted,
            report.overhead,
            report.file_size
        );

        let mut pages = Vec::new();
        page_nodes(&report.root, &mut pages);
        assert!(
            !pages.is_empty(),
            "{}: no page nodes in the report",
            path.display()
        );
        for page in &pages {
            assert_eq!(
                page.size,
                children_accounted(page),
                "{} with --top {max_children}: {} is {} bytes but its children add to {} ({:?})",
                path.display(),
                page.name,
                page.size,
                children_accounted(page),
                page.children
                    .iter()
                    .map(|c| (c.name.as_str(), c.size, accounted(c)))
                    .collect::<Vec<_>>()
            );
        }
        (report.file_size, pages.len())
    }

    #[test]
    fn trimmed_page_children_still_add_up() {
        let Some(path) = weasyprint() else { return };
        // No trimming at all: the reference point the others must match.
        let (_, untrimmed) = check(path, 0, Vec::new());
        assert_eq!(untrimmed, 10, "weasyprint.pdf has ten pages");
        // Trimming hides pages deeper in the tree as well as children, so the
        // number of visible page nodes drops; what is shown must still close.
        for max in [1, 2, 3, 6] {
            check(path, max, Vec::new());
        }
    }

    #[test]
    fn page_two_children_add_up_trimmed() {
        // The case that was wrong once: with `--top 2` page 2's listed
        // children were 0 + 2534 + 0 before the collapsed node carried the
        // bytes it hid. The page is 2534 bytes, its own content: the 55783
        // bytes of fonts it shares with the other nine pages are not its own
        // and sit in the `shared` entry instead.
        let Some(path) = weasyprint() else { return };
        let report = analyze(
            path,
            &Options {
                max_children: 2,
                pages: vec![2],
            },
        )
        .expect("weasyprint.pdf");
        assert_eq!(report.page_count, 10);
        let mut pages = Vec::new();
        page_nodes(&report.root, &mut pages);
        assert_eq!(pages.len(), 1, "only page 2 was asked for");
        assert_eq!(pages[0].size, 2534);
        assert_eq!(children_accounted(&pages[0]), 2534);
    }

    #[test]
    fn trimmed_page_children_add_up_on_a_real_manual() {
        let path = Path::new("/home/hematite/asrock-b850m-pro-rs-wifi-manual.pdf");
        if fs::metadata(path).is_err() {
            eprintln!("skipped: {} is not readable", path.display());
            return;
        }
        for max in [3, 6] {
            check(path, max, (1..=5).collect());
        }
    }

    #[test]
    fn shared_objects_leave_the_pages_and_are_counted_once() {
        let Some(path) = weasyprint() else { return };
        let report = analyze(path, &Options::default()).expect("weasyprint.pdf");
        assert!(
            report.shared > 0,
            "ten pages of the same fonts share their programs, so something must be shared"
        );
        // The tree still closes: every byte of the file is in exactly one
        // place, with the shared bytes moved out of the pages, not copied.
        let body: u64 = report.root.children.iter().map(accounted).sum();
        assert_eq!(
            body, report.file_size,
            "the tree adds to {body}, the file is {}",
            report.file_size
        );
        // A page holds only what no other page reaches.
        let mut pages = Vec::new();
        page_nodes(&report.root, &mut pages);
        let page_sum: u64 = pages.iter().map(|p| p.size).sum();
        assert!(
            page_sum + report.shared <= report.counted,
            "pages {page_sum} plus shared {} is more than the counted {}",
            report.shared,
            report.counted
        );
    }

    // -----------------------------------------------------------------------
    // Hand-built documents
    //
    // tests/data/weasyprint.pdf is not in git, so none of the tests below may
    // depend on it: each builds the document it needs, explicit about what is
    // shared, and writes it to a temporary file for `analyze` to read like any
    // other PDF.
    // -----------------------------------------------------------------------

    /// A PDF out of ready-made object bodies, object `i` of the slice being
    /// object number `i + 1`. Offsets are real, so the strict parser accepts it.
    fn build_pdf(objects: &[String]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n");
        let mut offsets = Vec::with_capacity(objects.len() + 1);
        offsets.push(0usize); // object 0 is always free
        for (i, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n{}\nendobj\n", i + 1, body).as_bytes());
        }
        let xref_at = out.len();
        let size = objects.len() + 1;
        out.extend_from_slice(format!("xref\n0 {size}\n").as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for offset in &offsets[1..] {
            out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!("trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n")
                .as_bytes(),
        );
        out
    }

    /// A stream object with a correct `/Length`.
    fn stream(content: &str) -> String {
        stream_with("", content)
    }

    /// The same, with the stream dictionary's other entries spelled out.
    fn stream_with(dict: &str, content: &str) -> String {
        let dict = if dict.is_empty() {
            String::new()
        } else {
            format!("{dict} ")
        };
        format!("<< {dict}/Length {} >>\nstream\n{content}endstream", content.len())
    }

    /// Write `bytes` to a temporary file, hand the path to `f`, and remove it.
    fn with_pdf<T>(tag: &str, bytes: &[u8], f: impl FnOnce(&Path) -> T) -> T {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut path = std::env::temp_dir();
        path.push(format!("pdf-sizes-{}-{tag}-{n}.pdf", std::process::id()));
        fs::write(&path, bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let out = f(&path);
        fs::remove_file(&path).ok();
        out
    }

    /// The first node of this kind, anywhere in the tree.
    fn find_kind(node: &Node, kind: Kind) -> Option<&Node> {
        if node.kind == kind {
            return Some(node);
        }
        node.children.iter().find_map(|c| find_kind(c, kind))
    }

    /// The nodes that stand for this object, in the order they appear.
    fn with_reference<'a>(node: &'a Node, id: u64, out: &mut Vec<&'a Node>) {
        if node.reference.map(|r| r.id) == Some(id) {
            out.push(node);
        }
        for child in &node.children {
            with_reference(child, id, out);
        }
    }

    /// Every node below this one, with its depth.
    fn all_nodes<'a>(node: &'a Node, depth: usize, out: &mut Vec<(usize, &'a Node)>) {
        out.push((depth, node));
        for child in &node.children {
            all_nodes(child, depth + 1, out);
        }
    }

    /// A node as JSON, for comparing two of them exactly.
    fn as_json(node: &Node) -> String {
        let mut out = String::new();
        node_json(node, 0, &mut out);
        out
    }

    /// Three pages. The font and the image are reached by all three; a second
    /// font and a second resource dictionary by pages 2 and 3 only, so a
    /// `--page 1` report must still count them; each page's own dictionary and
    /// content stream by one; the catalog and the page tree by no page at all.
    ///
    /// Three pages and not two: an object met on a third page must not be
    /// entered in the shared tree a second time, which two pages cannot show.
    fn sharing() -> Vec<u8> {
        build_pdf(&[
            // 1: catalog
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            // 2: page tree
            "<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3 >>".to_string(),
            // 3: page 1, with resources of its own
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] \
             /Resources 6 0 R /Contents 9 0 R >>"
                .to_string(),
            // 4, 5: pages 2 and 3, sharing resource object 12
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] \
             /Resources 12 0 R /Contents 10 0 R >>"
                .to_string(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] \
             /Resources 12 0 R /Contents 11 0 R >>"
                .to_string(),
            // 6: page 1's resources
            "<< /Font << /F1 7 0 R >> /XObject << /Im1 8 0 R >> >>".to_string(),
            // 7: the font every page reaches
            "<< /Type /Font /Subtype /Type1 /BaseFont /EveryPage /Encoding /WinAnsiEncoding >>"
                .to_string(),
            // 8: the image every page reaches
            stream_with(
                "/Type /XObject /Subtype /Image /Width 1 /Height 1 \
                 /ColorSpace /DeviceGray /BitsPerComponent 8",
                "ABCD",
            ),
            // 9, 10, 11: the contents, one per page
            stream("BT /F1 12 Tf 20 100 Td (one) Tj ET\n"),
            stream("BT /F1 12 Tf 20 100 Td (two) Tj ET\n"),
            stream("BT /F1 12 Tf 20 100 Td (three) Tj ET\n"),
            // 12: the resources of pages 2 and 3, which page 1 never reaches
            "<< /Font << /F1 7 0 R /F2 13 0 R >> /XObject << /Im1 8 0 R >> >>"
                .to_string(),
            // 13: the font of pages 2 and 3 only
            "<< /Type /Font /Subtype /Type1 /BaseFont /TwoPages /Encoding /WinAnsiEncoding >>"
                .to_string(),
        ])
    }

    /// One page dictionary that the page tree lists twice.
    fn page_listed_twice() -> Vec<u8> {
        build_pdf(&[
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R 3 0 R] /Count 2 >>".to_string(),
            // 3: the one page, listed twice
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] \
             /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>"
                .to_string(),
            stream("BT /F1 12 Tf 20 100 Td (twice) Tj ET\n"),
            "<< /Type /Font /Subtype /Type1 /BaseFont /Only /Encoding /WinAnsiEncoding >>"
                .to_string(),
        ])
    }

    /// One page that names the same image under two resource names.
    fn object_named_twice_on_a_page() -> Vec<u8> {
        build_pdf(&[
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] \
             /Resources << /XObject << /A 5 0 R /B 5 0 R >> >> /Contents 4 0 R >>"
                .to_string(),
            stream("q 10 0 0 10 0 0 cm /A Do /B Do Q\n"),
            stream_with(
                "/Type /XObject /Subtype /Image /Width 1 /Height 1 \
                 /ColorSpace /DeviceGray /BitsPerComponent 8",
                "ABCD",
            ),
        ])
    }

    /// A page that points at an object stream as well as at a font stored
    /// inside it. The font is object 7, which exists only in the stream.
    fn page_pointing_at_an_object_stream() -> Vec<u8> {
        let member = "<< /Type /Font /Subtype /Type1 /BaseFont /Inside >>";
        let header = "7 0 ";
        build_pdf(&[
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] \
             /Resources << /XObject << /X 6 0 R >> /Font << /F1 7 0 R >> >> \
             /Contents 4 0 R >>"
                .to_string(),
            stream("BT /F1 12 Tf 20 100 Td (inside) Tj ET\n"),
            // 5: nothing refers to it, it only keeps the numbering at 6
            "<< /Producer (pdf_tools test) >>".to_string(),
            // 6: the object stream, holding object 7
            stream_with(
                &format!("/Type /ObjStm /N 1 /First {}", header.len()),
                &format!("{header}{member}"),
            ),
        ])
    }

    /// Every counted byte is in exactly one place: a page, the shared entry, or
    /// the bytes no page reaches.
    #[test]
    fn the_three_places_add_up_to_the_counted_bytes() {
        with_pdf("three-way", &sharing(), |path| {
            let report = analyze(path, &Options::default()).expect("the built PDF");
            assert_eq!(report.page_count, 3);

            let mut pages = Vec::new();
            page_nodes(&report.root, &mut pages);
            let page_sum: u64 = pages.iter().map(|p| p.size).sum();
            assert_eq!(
                page_sum + report.shared + report.unreachable,
                report.counted,
                "pages {page_sum} + shared {} + unreachable {} is not the counted {}",
                report.shared,
                report.unreachable,
                report.counted
            );
            assert!(
                report.shared > 0,
                "all three pages reach the font and the image"
            );
            assert!(
                report.unreachable > 0,
                "the catalog and the page tree are reached by no page"
            );
            // The header and the JSON both state the three-way split.
            let text = report.render();
            assert!(
                text.lines().any(|l| l.starts_with("unreachable ")),
                "the header has no unreachable line"
            );
            assert!(
                report.to_json().contains("\"unreachable\": "),
                "the JSON has no unreachable field"
            );

            // The tree as printed closes too: counted objects plus overhead.
            let body: u64 = report.root.children.iter().map(accounted).sum();
            assert_eq!(body, report.file_size, "the tree does not add up to the file");
            for page in &pages {
                assert_eq!(
                    page.size,
                    children_accounted(page),
                    "{} is {} bytes but its children add to {}",
                    page.name,
                    page.size,
                    children_accounted(page)
                );
            }

            // What several pages reach is in the entry, with its bytes, once,
            // including the resources and font that only pages 2 and 3 reach.
            let shared = find_kind(&report.root, Kind::Shared).expect("a shared entry");
            for id in [7u64, 8, 12, 13] {
                let mut found = Vec::new();
                with_reference(shared, id, &mut found);
                assert_eq!(found.len(), 1, "object {id} should be in the entry once");
                assert!(accounted(found[0]) > 0, "object {id} lost its bytes");
            }

            // Page 1 keeps its own resources, which no other page reaches, and
            // in them a pointer to the font all three pages share.
            let resources = pages[0]
                .children
                .iter()
                .find(|c| c.name == "resources")
                .expect("the resources under page 1");
            assert!(resources.size > 0, "page 1's own resources stay in page 1");
            assert!(!resources.shared);
            let font = resources
                .children
                .iter()
                .find(|c| c.name == "font /F1")
                .expect("the font under page 1");
            assert_eq!(font.size, 0);
            assert!(font.shared);
            assert_eq!(
                font.note.as_deref(),
                Some("shared: pages 1, 2, 3"),
                "the font node should say where its bytes are counted"
            );
        });
    }

    /// The page filter decides what is printed, not what is counted: `shared`
    /// and `unreachable` are the same either way.
    #[test]
    fn a_page_filter_changes_what_is_printed_and_nothing_else() {
        with_pdf("filter", &sharing(), |path| {
            let all = analyze(path, &Options::default()).expect("the built PDF");
            let one = analyze(
                path,
                &Options {
                    max_children: 0,
                    pages: vec![1],
                },
            )
            .expect("the built PDF");

            assert_eq!(one.shared, all.shared, "shared changed with --page 1");
            assert_eq!(
                one.unreachable, all.unreachable,
                "unreachable changed with --page 1"
            );
            assert_eq!(one.counted, all.counted);
            assert_eq!(
                as_json(find_kind(&one.root, Kind::Shared).expect("a shared entry")),
                as_json(find_kind(&all.root, Kind::Shared).expect("a shared entry")),
                "the shared entry itself is not the same under a filter"
            );

            // The printed page is measured the same either way.
            let mut printed = Vec::new();
            page_nodes(&all.root, &mut printed);
            let mut only = Vec::new();
            page_nodes(&one.root, &mut only);
            assert_eq!(only.len(), 1, "only page 1 was asked for");
            assert_eq!(only[0].size, printed[0].size);

            // The hidden page's own bytes are in neither a printed page nor a
            // total, so the printed tree is smaller than the file.
            let body: u64 = one.root.children.iter().map(accounted).sum();
            assert!(
                body < one.file_size,
                "the hidden page's own bytes appeared out of nowhere"
            );
        });
    }

    /// A page dictionary listed twice in `/Kids`: its contents are shared, not
    /// lost, and no page-kind node ends up in the shared entry where `accounted`
    /// would stop at it and swallow its children.
    #[test]
    fn a_page_listed_twice_keeps_what_it_reaches() {
        with_pdf("twice", &page_listed_twice(), |path| {
            let report = analyze(path, &Options::default()).expect("the built PDF");
            assert_eq!(report.page_count, 2, "the same page, listed twice");

            let body: u64 = report.root.children.iter().map(accounted).sum();
            assert_eq!(
                body, report.file_size,
                "a page listed twice lost its contents: the tree adds to {body}, the file is {}",
                report.file_size
            );

            let mut pages = Vec::new();
            page_nodes(&report.root, &mut pages);
            assert_eq!(pages.len(), 2);

            let shared = find_kind(&report.root, Kind::Shared).expect("a shared entry");
            let mut inside = Vec::new();
            all_nodes(shared, 0, &mut inside);
            assert!(
                !inside.iter().any(|(_, n)| n.kind == Kind::Page),
                "a page node was moved into the shared entry"
            );
            // The dictionary, the content stream and the font all moved, and
            // each still has its bytes.
            for id in [3u64, 4, 5] {
                let mut found = Vec::new();
                with_reference(shared, id, &mut found);
                assert_eq!(found.len(), 1, "object {id} should be in the entry once");
                assert!(accounted(found[0]) > 0, "object {id} lost its bytes");
            }
            let page_sum: u64 = pages.iter().map(|p| p.size).sum();
            assert_eq!(page_sum + report.shared + report.unreachable, report.counted);
        });
    }

    /// The same object named twice on one page is counted once, on that page.
    /// It is not shared: a repeat on one page is not a second page.
    #[test]
    fn one_object_named_twice_on_a_page_is_not_shared() {
        with_pdf("named-twice", &object_named_twice_on_a_page(), |path| {
            let report = analyze(path, &Options::default()).expect("the built PDF");
            assert_eq!(report.shared, 0, "one page reaches the image, twice");

            let mut found = Vec::new();
            with_reference(&report.root, 5, &mut found);
            assert_eq!(found.len(), 2, "the image is named /A and /B");
            assert!(found[0].size > 0, "the first meeting counts the bytes");
            assert_eq!(found[1].size, 0, "the second is a pointer");
            let note = found[1].note.as_deref().unwrap_or("");
            assert!(
                !note.contains("shared"),
                "a second meeting on the same page is not sharing: {note}"
            );
            assert!(
                note.contains("page 1"),
                "the pointer should name the page that counts it: {note}"
            );

            let mut pages = Vec::new();
            page_nodes(&report.root, &mut pages);
            let page_sum: u64 = pages.iter().map(|p| p.size).sum();
            assert_eq!(page_sum + report.shared + report.unreachable, report.counted);
        });
    }

    /// An object stream a page points at: the stream's bytes belong to no page,
    /// so they are counted once at the document level and summed in
    /// `unreachable`, and the tree still closes.
    #[test]
    fn an_object_stream_a_page_points_at_is_counted_once() {
        with_pdf("objstm", &page_pointing_at_an_object_stream(), |path| {
            let report = analyze(path, &Options::default()).expect("the built PDF");

            let body: u64 = report.root.children.iter().map(accounted).sum();
            assert_eq!(
                body, report.file_size,
                "the stream's bytes are counted but printed nowhere"
            );

            let mut found = Vec::new();
            with_reference(&report.root, 6, &mut found);
            assert_eq!(
                found.len(),
                2,
                "the stream, once on the page and once at the document level"
            );
            assert_eq!(found[0].size, 0, "the page's pointer");
            assert!(
                found[1].size > 0,
                "the document-level node carries the stream's bytes"
            );
            assert!(
                report.unreachable >= found[1].size,
                "the stream's bytes should be part of the unreachable total"
            );

            // The font inside the stream has no bytes of its own and keeps the
            // note that says where it is.
            let mut member = Vec::new();
            with_reference(&report.root, 7, &mut member);
            assert!(!member.is_empty());
            assert_eq!(member[0].size, 0);
            assert_eq!(
                member[0].note.as_deref(),
                Some("inside object stream 6"),
                "the walk's note must survive the split"
            );

            // A member with no bytes of its own is not entered in the shared
            // entry: it has nothing to count there, and its note says where it
            // actually lives.
            assert_eq!(report.shared, 0, "nothing in this document is shared");
            let shared = find_kind(&report.root, Kind::Shared).expect("a shared entry");
            let mut entered = Vec::new();
            with_reference(shared, 7, &mut entered);
            assert!(
                entered.is_empty(),
                "a 0-byte member was entered in the shared entry"
            );
        });
    }
}
