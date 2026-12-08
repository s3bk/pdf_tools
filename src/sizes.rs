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
//! * A page's size is the sum of the distinct objects only that page reaches.
//!   An object two or more pages reach is in no page's size: it is reported
//!   once, in the `shared` entry at the end, with the pages that reach it. So
//!   the pages plus the shared entry are the document's objects, each once.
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
    /// `shared` entry, or earlier on this very page. `note` says where, and
    /// `size` above is 0: the bytes are shown once, where they are counted.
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
    /// Every page is still walked, so the document total, the `shared` entry
    /// and the page lists in it are the same as they would be without the
    /// filter; the filter only decides which pages are printed.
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
    /// entry at the end of the tree, and in no page's size.
    pub shared: u64,
    /// The pages the page tree has, whether they were reported or not.
    pub page_count: u32,
    /// What went wrong or had to be approximated while measuring.
    pub notes: Vec<String>,
    /// The tree. Its size is `file_size`, and its children are the catalog,
    /// the object streams and the overhead line.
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
        page_total: 0,
        page: None,
        reached_streams: BTreeSet::new(),
        reach: Reach::default(),
        options,
    };

    let mut page_count = 0u32;
    let mut seen_tree: HashSet<u64> = HashSet::new();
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

    // What more than one page reaches belongs to none of them: it moves into
    // one shared entry at the end, and each page keeps only its own bytes.
    let sizes: BTreeMap<u64, u64> = walker
        .objects
        .iter()
        .map(|(id, o)| (*id, o.size))
        .collect();
    let shared = split_shared(&mut catalog, &walker.reach, &sizes);
    let shared_bytes = shared.size;

    let counted = walker.counted;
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
    /// level, `Some(n)` for page n. Used for the `shared, first on ...` note.
    first: HashMap<u64, Option<u32>>,
    /// Objects reached on the page being measured.
    page_seen: HashSet<u64>,
    /// The running total of the page being measured.
    page_total: u64,
    /// The page being measured, `None` at the document level.
    page: Option<u32>,
    /// Object streams whose members the walk reached.
    reached_streams: BTreeSet<u64>,
    /// Where each object was reached: on which pages, or in the document tree.
    reach: Reach,
    options: &'a Options,
}

/// Where the walk met each object.
///
/// An object's own bytes belong to a page only when no other page reaches it,
/// so the walk records the pages instead: whether a font is shared is not known
/// until every page has been measured.
#[derive(Default)]
struct Reach {
    /// The pages that reached the object, once each, in the order walked.
    pages: HashMap<u64, Vec<u32>>,
    /// The objects the document level reached: the catalog, the page tree and
    /// the object streams, which belong to no page.
    doc: HashSet<u64>,
}

impl Reach {
    /// Record one meeting: `page` is `Some(n)` on page n, `None` for a reach
    /// from the document level.
    fn note(&mut self, id: u64, page: Option<u32>) {
        match page {
            Some(n) => {
                let pages = self.pages.entry(id).or_default();
                if !pages.contains(&n) {
                    pages.push(n);
                }
            }
            None => {
                self.doc.insert(id);
            }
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
    /// it is known whether more than one page reaches the object.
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
            let note = match first {
                Some(Some(p)) => format!("shared, first on page {p}"),
                Some(None) => "shared, first in the document tree".to_string(),
                None => "shared, counted on this page already".to_string(),
            };
            return (0, true, Some(note), false);
        }
        if self.page.is_some() {
            self.page_total += size;
        }
        match first {
            None => {
                self.counted += size;
                self.first.insert(id, self.page);
                (size, false, None, true)
            }
            Some(place) => {
                let note = match place {
                    Some(p) => format!("shared, first on page {p}"),
                    None => "shared, first in the document tree".to_string(),
                };
                (size, true, Some(note), true)
            }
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
    fn tree_node(
        &mut self,
        name: String,
        pref: PlainRef,
        depth: usize,
        inherited: &Option<Primitive>,
        seen: &mut HashSet<u64>,
        page_count: &mut u32,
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
                    }
                } else {
                    let child = self.tree_node(
                        "pages".to_string(),
                        kid_ref,
                        depth + 1,
                        &resources,
                        seen,
                        page_count,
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
    /// The size set here is the page total, everything distinct the page
    /// reaches; [`split_shared`] rewrites it to what only this page reaches
    /// once the whole document has been walked and the shared objects are
    /// known.
    fn page_node(&mut self, pref: PlainRef, n: u32, inherited: &Option<Primitive>) -> Node {
        let saved = (self.page, self.page_total);
        self.page = Some(n);
        self.page_total = 0;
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
        let size = self.page_total;

        self.page = saved.0;
        self.page_total = saved.1;
        self.page_seen.clear();

        Node {
            name: format!("page {n}"),
            kind: Kind::Page,
            reference: Some(pref),
            size,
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

/// Move what more than one page reaches out of the pages and into one `shared`
/// node, and leave each page with what only that page reaches.
///
/// Returns the `shared` node, whose size is the sum of the objects that moved.
///
/// Two rules make the split honest:
///
/// * A node inherits its parent's pages. The contents of a form XObject used on
///   three pages are reached on all three, but the walk expands the form only
///   where it first met it, so their own page list would name one page.
/// * An object the document tree reaches is not a page's, and its bytes are
///   already reported there: on a page it becomes a pointer with size 0.
fn split_shared(catalog: &mut Node, reach: &Reach, sizes: &BTreeMap<u64, u64>) -> Node {
    // The first place each shared object was met, as a node carrying its own
    // bytes, and the shared object it hangs under (if any).
    let mut moved: BTreeMap<u64, (Node, Option<u64>)> = BTreeMap::new();
    let mut order: Vec<u64> = Vec::new();
    walk_split(catalog, &[], false, None, reach, sizes, &mut moved, &mut order);

    let mut under: BTreeMap<Option<u64>, Vec<u64>> = BTreeMap::new();
    for id in &order {
        let parent = moved[id].1;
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
/// that belong somewhere else, and hand the pages down to its children.
///
/// Returns the pages this node is on, its own and its parent's together.
#[allow(clippy::too_many_arguments)]
fn walk_split(
    node: &mut Node,
    inherited: &[u32],
    in_page: bool,
    parent_shared: Option<u64>,
    reach: &Reach,
    sizes: &BTreeMap<u64, u64>,
    moved: &mut BTreeMap<u64, (Node, Option<u64>)>,
    order: &mut Vec<u64>,
) -> Vec<u32> {
    let own = node
        .reference
        .and_then(|r| reach.pages.get(&r.id))
        .map(|pages| pages.as_slice())
        .unwrap_or(&[]);
    let pages = joined(inherited, own);

    let child_in_page = in_page || node.kind == Kind::Page;
    let mut child_parent = parent_shared;

    if let Some(r) = node.reference {
        // The notes the walk wrote, in the words the split now uses.
        if let Some(note) = node.note.as_deref() {
            if note.starts_with("shared, first in the document tree") {
                node.note = Some("already counted in the document tree".to_string());
            } else if note.starts_with("shared, counted on this page already") {
                node.note = Some("already counted on this page".to_string());
            }
        }
        if reach.doc.contains(&r.id) {
            if in_page {
                node.size = 0;
                node.shared = true;
                node.note = Some("counted in the document tree".to_string());
            }
        } else if pages.len() > 1 {
            let list = page_list(&pages);
            if let std::collections::btree_map::Entry::Vacant(unreported) = moved.entry(r.id) {
                let mut bare = node.clone();
                bare.children.clear();
                bare.size = sizes.get(&r.id).copied().unwrap_or(0);
                bare.shared = true;
                bare.note = Some(list.clone());
                unreported.insert((bare, parent_shared));
                order.push(r.id);
            }
            node.size = 0;
            node.shared = true;
            node.note = Some(format!("shared: {list}"));
            child_parent = Some(r.id);
        }
    }
    for child in &mut node.children {
        walk_split(
            child,
            &pages,
            child_in_page,
            child_parent,
            reach,
            sizes,
            moved,
            order,
        );
    }
    if node.kind == Kind::Page {
        // What only this page reaches, which is what its children now carry.
        node.size = node.children.iter().map(accounted).sum();
    }
    pages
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
        let _ = writeln!(out, "file      {}", self.path.display());
        let _ = writeln!(
            out,
            "size      {:>12} bytes  {}",
            self.file_size,
            human(self.file_size)
        );
        let _ = writeln!(
            out,
            "counted   {:>12} bytes  {}",
            self.counted,
            human(self.counted)
        );
        let _ = writeln!(
            out,
            "overhead  {:>12} bytes  {}",
            self.overhead,
            human(self.overhead)
        );
        let _ = writeln!(
            out,
            "shared    {:>12} bytes  {}",
            self.shared,
            human(self.shared)
        );
        let _ = writeln!(out, "pages     {:>12}", self.page_count);
        for note in &self.notes {
            let _ = writeln!(out, "note      {note}");
        }
        let _ = writeln!(
            out,
            "note      a page counts only the objects no other page reaches; what two\n\
             \x20         pages reach is in the shared entry at the end, counted once"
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
}
