//! The command registry — every verb as one record, and the one place a host adds its own.
//!
//! `GUIDE-SHELL-FRAMING` §5.2: when a palette or a form consumes a shared shell library, **every verb
//! declares its parameter schema**. This module is that declaration. A record carries what every face
//! needs to show and reach a command — the shell line's `help` and completion, a palette entry, a form,
//! a Guide step, an agent's tool description — so none of them keeps a second list.
//!
//! **One registry, three registrars** (browser-rust `MODEL-THE-TOOLSET-COMMANDS-FACES-AND-NOTICES` §4):
//! this crate registers Tier C and E ([`SHELL_COMMANDS`]); a host adds its **probes** (its own answer to a
//! shared verb) and its **face commands** (about its own screen) through [`Registry::register`]. A host
//! never renames a crate verb (§4.3), so registering a name or alias already present is refused.
//!
//! **What a record is not:** authority. The effect class is *consent* — whether a face may run the
//! command unasked (`Navigate`), needs it asked (`Act`), or needs it confirmed (`Destroy`) — and never
//! authority, which the SDK call enforces by capability (§3.8). Nothing a request carries raises a
//! command's class or its availability; the host that runs a command classifies it.
//!
//! **Dispatch is still [`crate::dispatcher::dispatch`]'s `match`.** The records declare the schema and
//! the gates below hold the two together (every matched name is registered; every registered name is
//! matched). Expanding aliases by the schema instead of by per-verb positions is the next step.

use crate::result::{InfoRow, ListingSection, ShellError, VerbOutput};

/// Which tier of `GUIDE-SHELL-FRAMING` §3.2 a command belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// Core, required of every shell.
    Core,
    /// One per loaded extension (SHOULD).
    Extension,
    /// The application's own (MAY): a host's probes and face commands.
    Application,
}

/// What running a command does, as a face must ask the person about it. **Consent, never authority.**
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Effect {
    /// Shows, opens or moves the view; changes nothing. A link or a Guide step may run it unasked.
    Navigate,
    /// Changes a tree, a connection or a running process. Run only when the person asked.
    Act,
    /// Removes, ends or replaces something that cannot be had back. Needs a confirm.
    Destroy,
}

impl Effect {
    pub fn label(self) -> &'static str {
        match self {
            Effect::Navigate => "navigate",
            Effect::Act => "act",
            Effect::Destroy => "destroy",
        }
    }
}

/// What an argument is. Decides how a face prompts for it and how the dispatcher resolves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A tree path: absolute, relative to the working directory, or `@alias[/...]`.
    Path,
    /// A peer: an id, an id prefix or `@alias`, resolved to a bare peer id.
    Peer,
    /// A literal word, passed through unchanged.
    Text,
    /// A non-negative whole number.
    Number,
    /// A content hash in hex.
    Hash,
    /// JSON: every remaining word, joined.
    Json,
    /// One of a fixed set of words.
    Choice(&'static [&'static str]),
    /// A window type from the host's catalog (`AppActionSink::available_windows`).
    Window,
    /// A connection address (`ws://…`, `memory://…`).
    Address,
}

/// One declared argument: a positional, or a flag when its name starts with `-`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Param {
    /// The positional's placeholder (`path`) or the flag itself (`--depth`).
    pub name: &'static str,
    /// For a flag, the kind of its value; `None` is a switch with no value.
    pub kind: Option<Kind>,
    pub required: bool,
    /// May be given more than once (a positional: every remaining word).
    pub repeats: bool,
}

impl Param {
    pub const fn req(name: &'static str, kind: Kind) -> Self {
        Self {
            name,
            kind: Some(kind),
            required: true,
            repeats: false,
        }
    }
    pub const fn opt(name: &'static str, kind: Kind) -> Self {
        Self {
            name,
            kind: Some(kind),
            required: false,
            repeats: false,
        }
    }
    pub const fn rest(name: &'static str, kind: Kind) -> Self {
        Self {
            name,
            kind: Some(kind),
            required: false,
            repeats: true,
        }
    }
    /// A flag carrying a value: `--depth N`.
    pub const fn flag(name: &'static str, kind: Kind) -> Self {
        Self {
            name,
            kind: Some(kind),
            required: false,
            repeats: false,
        }
    }
    /// A flag given more than once: `--input name=hex`.
    pub const fn flag_many(name: &'static str, kind: Kind) -> Self {
        Self {
            name,
            kind: Some(kind),
            required: false,
            repeats: true,
        }
    }
    /// A switch with no value: `--paths`.
    pub const fn switch(name: &'static str) -> Self {
        Self {
            name,
            kind: None,
            required: false,
            repeats: false,
        }
    }

    pub fn is_flag(&self) -> bool {
        self.name.starts_with('-')
    }

    /// The placeholder a synopsis shows for this argument.
    pub fn synopsis(&self) -> String {
        let value = |k: Kind, name: &str| match k {
            Kind::Choice(words) => format!("<{}>", words.join("|")),
            _ => format!("<{}>", name),
        };
        if self.is_flag() {
            let inner = match self.kind {
                None => self.name.to_string(),
                Some(k) => format!("{} {}", self.name, value(k, &flag_placeholder(k))),
            };
            let one = format!("[{}]", inner);
            return if self.repeats {
                format!("{}...", one)
            } else {
                one
            };
        }
        let kind = self.kind.unwrap_or(Kind::Text);
        let core = match kind {
            Kind::Choice(_) => value(kind, self.name),
            _ => self.name.to_string(),
        };
        let core = core
            .trim_start_matches('<')
            .trim_end_matches('>')
            .to_string();
        let dots = if self.repeats { "..." } else { "" };
        if self.required {
            format!("<{}>{}", core, dots)
        } else {
            format!("[{}]{}", core, dots)
        }
    }
}

fn flag_placeholder(k: Kind) -> String {
    match k {
        Kind::Number => "n".into(),
        Kind::Path => "path".into(),
        Kind::Hash => "hex".into(),
        _ => "value".into(),
    }
}

/// What must be true for a command to be **available** here. Evaluating it is the host's: it holds the
/// operations this deployment dispatches (`composition::supports` in browser-rust) and knows its faces.
/// A host that lacks what a command needs declares it unavailable; it never fails it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Needs {
    /// Only a bound peer.
    Peer,
    /// An extension handler, at this binding pattern, on the peer the command addresses.
    Handler(&'static str),
    /// A host capability exposed through [`crate::AppActionSink`]: `windows`, `tails`, `peers`.
    Host(&'static str),
    /// A screen of the host's own: a face command. Absent where there is no screen.
    Face(&'static str),
}

/// Where `help` groups a command. The order of the variants is the order of the sections.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Section {
    Navigation,
    Inspection,
    Writes,
    Handlers,
    PeerLifecycle,
    Connection,
    Live,
    Identity,
    Compute,
    Processes,
    Repositories,
    Chat,
    Builds,
    Session,
    /// A host's own commands.
    Host,
}

impl Section {
    pub fn title(self) -> &'static str {
        match self {
            Section::Navigation => "Navigation:",
            Section::Inspection => "Inspection:",
            Section::Writes => "Writes:",
            Section::Handlers => "Handlers:",
            Section::PeerLifecycle => "Peer lifecycle (queues an app-level action):",
            Section::Connection => "Connection:",
            Section::Live => "Live subscriptions:",
            Section::Identity => "Identity:",
            Section::Compute => "Compute:",
            Section::Processes => "Processes (host/process, on the peer the path names):",
            Section::Repositories => "Repositories (on this peer):",
            Section::Chat => "Chat (on this peer):",
            Section::Builds => "Builds and jobs (host/workload, on the peer the path names):",
            Section::Session => "Windows + session:",
            Section::Host => "This host's commands:",
        }
    }
}

/// One command. A verb with sub-ops lists them as `subcommands`; each is a full record of its own, so a
/// palette entry, a form and an effect class exist per sub-op (`peer list` navigates, `peer delete`
/// destroys).
#[derive(Clone, Copy, Debug)]
pub struct Command {
    pub name: &'static str,
    /// Other words that reach the same command (`remove` for `rm`). Never a rename (§4.3).
    pub aliases: &'static [&'static str],
    pub tier: Tier,
    pub section: Section,
    /// For a verb with sub-ops: what it does with none, or the strongest of them when it needs one.
    pub effect: Effect,
    /// One line for the person and the agent alike: help, the palette, a Guide step, an agent's tool.
    pub summary: &'static str,
    pub params: &'static [Param],
    pub subcommands: &'static [Command],
    pub needs: Needs,
    /// Lines `help <verb>` adds after the synopsis: an example, a caveat.
    pub notes: &'static [&'static str],
}

impl Command {
    /// A leaf with no sub-ops. Fill `aliases`, `subcommands`, `notes` by struct update.
    pub const fn new(
        name: &'static str,
        tier: Tier,
        section: Section,
        effect: Effect,
        summary: &'static str,
        params: &'static [Param],
        needs: Needs,
    ) -> Self {
        Self {
            name,
            aliases: &[],
            tier,
            section,
            effect,
            summary,
            params,
            subcommands: &[],
            needs,
            notes: &[],
        }
    }

    /// Does `word` name this command (its name or an alias)?
    pub fn answers_to(&self, word: &str) -> bool {
        self.name == word || self.aliases.contains(&word)
    }

    /// The sub-op `word` names, if any.
    pub fn subcommand(&self, word: &str) -> Option<&Command> {
        self.subcommands.iter().find(|c| c.answers_to(word))
    }

    /// The strongest effect this command or any sub-op can have — the class a face that cannot see
    /// which sub-op will run must assume.
    pub fn strongest_effect(&self) -> Effect {
        self.subcommands
            .iter()
            .map(Command::strongest_effect)
            .fold(self.effect, Effect::max)
    }

    /// `name <params>`, the parameter part of a help row.
    pub fn synopsis(&self) -> String {
        let mut s = self.name.to_string();
        for p in self.params {
            s.push(' ');
            s.push_str(&p.synopsis());
        }
        s
    }
}

/// A command a [`Registry`] could not take, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegisterError {
    /// The word is already a command's name or alias. A host hides or overrides; it never renames.
    Taken {
        word: &'static str,
        by: &'static str,
    },
    /// A host registers Tier A only; Tier C and E are this crate's.
    NotApplication { name: &'static str },
}

impl std::fmt::Display for RegisterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegisterError::Taken { word, by } => write!(f, "'{word}' is already {by}'s"),
            RegisterError::NotApplication { name } => {
                write!(f, "'{name}': a host registers Tier A commands only")
            }
        }
    }
}

/// Every command one shell answers: this crate's, then the host's.
#[derive(Clone, Debug)]
pub struct Registry {
    commands: Vec<Command>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::shell()
    }
}

impl Registry {
    /// This crate's commands, Tier C and E. A host starts here and registers its own.
    pub fn shell() -> Self {
        Self {
            commands: SHELL_COMMANDS.to_vec(),
        }
    }

    /// Add a host's command (a probe or a face command). Refused if its name or an alias is taken, or
    /// if it is not Tier A.
    pub fn register(&mut self, command: Command) -> Result<(), RegisterError> {
        if command.tier != Tier::Application {
            return Err(RegisterError::NotApplication { name: command.name });
        }
        for word in std::iter::once(&command.name).chain(command.aliases) {
            if let Some(by) = self.lookup(word) {
                return Err(RegisterError::Taken { word, by: by.name });
            }
        }
        self.commands.push(command);
        Ok(())
    }

    /// Replace the `help` text a command shows, keeping its name — §4.4's *override help*. Returns
    /// `false` when no command has that name.
    pub fn override_summary(&mut self, name: &str, summary: &'static str) -> bool {
        match self.commands.iter_mut().find(|c| c.name == name) {
            Some(c) => {
                c.summary = summary;
                true
            }
            None => false,
        }
    }

    pub fn commands(&self) -> &[Command] {
        &self.commands
    }

    /// The command a word names, by name or alias.
    pub fn lookup(&self, word: &str) -> Option<&Command> {
        self.commands.iter().find(|c| c.answers_to(word))
    }

    /// Every name and alias, sorted: what a verb-position completer matches against.
    pub fn words(&self) -> Vec<&'static str> {
        let mut v: Vec<&'static str> = self
            .commands
            .iter()
            .flat_map(|c| std::iter::once(c.name).chain(c.aliases.iter().copied()))
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Completion for the word being typed. At the verb position, the names starting with it; after a
    /// verb with sub-ops, that verb's sub-op names. Arguments are the host's (paths, peers).
    pub fn complete(&self, line: &str) -> Vec<&'static str> {
        let words: Vec<&str> = line.split_whitespace().collect();
        let typing_new = line.ends_with(char::is_whitespace) || line.is_empty();
        let (done, partial) = if typing_new {
            (words.as_slice(), "")
        } else {
            (
                &words[..words.len().saturating_sub(1)],
                *words.last().unwrap_or(&""),
            )
        };
        match done {
            [] => self
                .words()
                .into_iter()
                .filter(|w| w.starts_with(partial))
                .collect(),
            [verb] => match self.lookup(verb) {
                Some(c) => c
                    .subcommands
                    .iter()
                    .map(|s| s.name)
                    .filter(|w| w.starts_with(partial))
                    .collect(),
                None => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    /// The help rows, derived: one row per command, or per sub-op, grouped by section.
    pub fn help_lines(&self) -> Vec<String> {
        let mut lines = vec![
            "All tree ops operate on the BOUND peer's tree (this window).".to_string(),
            "To inspect another peer, open a new shell bound to it.".to_string(),
        ];
        let mut sections: Vec<Section> = self.commands.iter().map(|c| c.section).collect();
        sections.sort_unstable();
        sections.dedup();
        for section in sections {
            lines.push(String::new());
            lines.push(section.title().to_string());
            for c in self.commands.iter().filter(|c| c.section == section) {
                if c.subcommands.is_empty() {
                    lines.push(row(&c.synopsis(), c.summary));
                } else {
                    for s in c.subcommands {
                        lines.push(row(&format!("{} {}", c.name, s.synopsis()), s.summary));
                    }
                }
                if !c.aliases.is_empty() {
                    lines.push(row(
                        &c.aliases.join(", "),
                        &format!("Same as `{}`.", c.name),
                    ));
                }
            }
        }
        lines.push(String::new());
        lines.push(
            "`help <verb>` shows one command: its arguments, its sub-ops, what it changes.".into(),
        );
        lines.push(String::new());
        lines.push(
            "Aliases: @self (bound peer)  @primary / @system / @default (primary peer)".into(),
        );
        lines.push("  @<label>                   Resolves to the peer with matching label.".into());
        lines.push(
            "  @<pid-prefix>              Resolves to the peer whose id starts with prefix.".into(),
        );
        lines
    }

    /// `help [<verb> [<sub-op>]]`.
    pub fn help(&self, args: &[&str]) -> Result<VerbOutput, ShellError> {
        let Some(word) = args.first() else {
            return Ok(VerbOutput::Info(
                self.help_lines().into_iter().map(InfoRow::text).collect(),
            ));
        };
        let command = self
            .lookup(word)
            .ok_or_else(|| ShellError::not_found(format!("help: no command '{word}'")))?;
        let (title, c) = match args.get(1) {
            Some(sub) => {
                let s = command.subcommand(sub).ok_or_else(|| {
                    ShellError::not_found(format!("help: '{}' has no sub-op '{sub}'", command.name))
                })?;
                (format!("{} {}", command.name, s.name), s)
            }
            None => (command.name.to_string(), command),
        };
        Ok(VerbOutput::Listing {
            sections: vec![ListingSection::with_header(title, describe(command, c))],
        })
    }
}

/// `help <verb>`'s body: the summary, the synopsis, what it changes and needs, the sub-ops.
fn describe(parent: &Command, c: &Command) -> Vec<String> {
    let mut rows = vec![format!("  {}", c.summary), String::new()];
    let prefix = if std::ptr::eq(parent, c) {
        String::new()
    } else {
        format!("{} ", parent.name)
    };
    rows.push(format!("  usage: {}{}", prefix, c.synopsis()));
    let effect = c.strongest_effect();
    rows.push(format!(
        "  effect: {}{}",
        effect.label(),
        if c.subcommands.is_empty() || effect == c.effect {
            ""
        } else {
            " (its strongest sub-op)"
        }
    ));
    match c.needs {
        Needs::Peer => {}
        Needs::Handler(h) => {
            rows.push(format!("  needs: the {h} handler on the peer it addresses"))
        }
        Needs::Host(h) => rows.push(format!("  needs: a host that manages {h}")),
        Needs::Face(f) => rows.push(format!("  needs: {f} (absent where there is no screen)")),
    }
    if !c.aliases.is_empty() {
        rows.push(format!("  also: {}", c.aliases.join(", ")));
    }
    if !c.subcommands.is_empty() {
        rows.push(String::new());
        for s in c.subcommands {
            rows.push(row(&format!("{} {}", c.name, s.synopsis()), s.summary));
        }
    }
    for n in c.notes {
        rows.push(format!("  {n}"));
    }
    rows
}

fn row(synopsis: &str, summary: &str) -> String {
    if synopsis.len() < 29 {
        format!("  {:<29}{}", synopsis, summary)
    } else {
        format!("  {}   {}", synopsis, summary)
    }
}

// ---------------------------------------------------------------------------------------------------
// This crate's commands. The order inside a section is the order `help` lists them.
// ---------------------------------------------------------------------------------------------------

use Effect::{Act, Destroy, Navigate};
use Kind::{Address, Choice, Hash, Json, Number, Path, Peer, Text, Window};
use Section as S;
use Tier::{Core, Extension};

const PROCESS: &str = entity_sdk_process::PATTERN;
const WORKLOAD: &str = entity_sdk_workload::PATTERN;
const COMPUTE: &str = "system/compute";

const fn sub(
    name: &'static str,
    effect: Effect,
    summary: &'static str,
    params: &'static [Param],
) -> Command {
    // A sub-op's tier, section and needs are its verb's; `help` and the gates read the verb's.
    Command::new(
        name,
        Core,
        S::Navigation,
        effect,
        summary,
        params,
        Needs::Peer,
    )
}

/// Every command this crate answers. [`crate::dispatcher::VERBS`] is held equal to it by a gate.
pub const SHELL_COMMANDS: &[Command] = &[
    // Navigation
    Command::new("pwd", Core, S::Navigation, Navigate, "Print the current working directory.", &[], Needs::Peer),
    Command::new(
        "cd",
        Core,
        S::Navigation,
        Navigate,
        "Navigate within the tree. Absolute, relative, or @alias[/...].",
        &[Param::req("path", Path)],
        Needs::Peer,
    ),
    Command::new("ls", Core, S::Navigation, Navigate, "List children under path (or wd).", &[Param::opt("path", Path)], Needs::Peer),
    // Inspection
    Command::new("cat", Core, S::Inspection, Navigate, "Show the entity at path.", &[Param::req("path", Path)], Needs::Peer),
    Command::new(
        "tree",
        Core,
        S::Inspection,
        Navigate,
        "Recursive listing under path.",
        &[Param::opt("path", Path), Param::flag("--depth", Number)],
        Needs::Peer,
    ),
    Command::new("query", Extension, S::Inspection, Navigate, "Find entities by type. Streaming.", &[Param::req("type", Text)], Needs::Peer),
    Command::new("count", Extension, S::Inspection, Navigate, "Count entities by type.", &[Param::req("type", Text)], Needs::Peer),
    Command::new("info", Core, S::Inspection, Navigate, "Show bound peer, primary, arm, counts, wd.", &[], Needs::Peer),
    Command {
        subcommands: &[
            sub("chain", Navigate, "Walk continuations and chain-error markers for a chain.", &[Param::req("chain-id", Text)]),
            sub("under", Navigate, "List every binding under a prefix.", &[Param::req("prefix", Path)]),
            sub("errors", Navigate, "Every chain-error marker, grouped by chain.", &[]),
            sub("entity", Navigate, "Read and pretty-print the entity at a path.", &[Param::req("path", Path)]),
            sub("dump", Navigate, "Look up an entity by content hash.", &[Param::req("hash", Hash), Param::switch("--paths")]),
            sub("find", Navigate, "Substring search over paths on the bound peer.", &[Param::req("substring", Text), Param::flag("--limit", Number)]),
            sub("tap", Navigate, "Open the live dispatch-event view (Path Tap) for the bound peer.", &[]),
            sub("help", Navigate, "What inspect reads, and from where.", &[]),
        ],
        ..Command::new("inspect", Extension, S::Inspection, Navigate, "Observe the substrate: chains, bindings, errors, hashes.", &[], Needs::Peer)
    },
    // Writes
    Command::new(
        "put",
        Core,
        S::Writes,
        Act,
        "Store an entity (parsed JSON body, or null).",
        &[Param::req("path", Path), Param::req("type", Text), Param::rest("json", Json)],
        Needs::Peer,
    ),
    Command {
        aliases: &["remove"],
        ..Command::new("rm", Core, S::Writes, Destroy, "Remove the entity at path.", &[Param::req("path", Path)], Needs::Peer)
    },
    // Handlers
    Command {
        notes: &["An operation can do anything its handler does, so `exec` is classed destroy: a face confirms it."],
        ..Command::new(
            "exec",
            Core,
            S::Handlers,
            Destroy,
            "Execute a handler operation. Streaming.",
            &[Param::req("handler-uri", Path), Param::req("op", Text), Param::rest("json", Json)],
            Needs::Peer,
        )
    },
    // Peer lifecycle
    Command {
        aliases: &["peers"],
        subcommands: &[
            Command { aliases: &["ls"], ..sub("list", Navigate, "Show local and remote peers.", &[]) },
            Command {
                aliases: &["new"],
                ..sub(
                    "create",
                    Act,
                    "Create a peer.",
                    &[Param::req("mode", Choice(&["frontend", "memory", "opfs"])), Param::opt("label", Text)],
                )
            },
            Command {
                aliases: &["rm", "remove"],
                ..sub("delete", Destroy, "Delete a backend peer (refuses primary).", &[Param::req("peer", Peer)])
            },
            Command {
                aliases: &["label"],
                ..sub("rename", Act, "Set or clear a peer label.", &[Param::req("peer", Peer), Param::opt("label", Text)])
            },
        ],
        notes: &["`peers` with no sub-op is `peer list`."],
        ..Command::new("peer", Core, S::PeerLifecycle, Navigate, "Local and remote peers: list, create, delete, rename.", &[], Needs::Host("peers"))
    },
    // Connection
    Command::new(
        "connect",
        Core,
        S::Connection,
        Act,
        "Open a connection. Schemes: ws:// wss:// memory:// xworker://",
        &[Param::req("address", Address)],
        Needs::Peer,
    ),
    Command::new("disconnect", Core, S::Connection, Act, "Close a remote connection.", &[Param::req("peer", Peer)], Needs::Peer),
    Command::new("network", Extension, S::Connection, Navigate, "Every connected peer by what it serves: native access or a browser peer, and what it offers.", &[Param::opt("peer", Peer)], Needs::Peer),
    // Live subscriptions
    Command::new("tail", Core, S::Live, Navigate, "Stream tree change events under prefix.", &[Param::req("prefix", Path)], Needs::Host("tails")),
    Command::new("tails", Core, S::Live, Navigate, "List active tail subscriptions.", &[], Needs::Host("tails")),
    Command::new("untail", Core, S::Live, Navigate, "Stop a tail (or all).", &[Param::req("prefix|all", Text)], Needs::Host("tails")),
    // Identity
    Command {
        subcommands: &[
            sub("status", Navigate, "Show whether bootstrap is complete.", &[]),
            sub("export", Act, "Export identity as a portable CBOR bundle (hex). Shows key material.", &[]),
            sub("import", Destroy, "Restore identity from a previously-exported bundle.", &[Param::req("hex", Text)]),
        ],
        notes: &["With no sub-op: bootstrap [--threshold N] [--label X], 1-of-1 by default."],
        ..Command::new(
            "bootstrap",
            Core,
            S::Identity,
            Act,
            "Bootstrap this peer's identity stack (1-of-1 default).",
            &[Param::flag("--threshold", Number), Param::flag("--label", Text)],
            Needs::Peer,
        )
    },
    // Compute
    Command {
        subcommands: &[
            sub("eval", Act, "Evaluate the expression at this tree path.", &[Param::req("expr-path", Path), Param::flag("--budget", Number)]),
            sub("install", Act, "Install a reactive subgraph rooted here.", &[Param::req("root-path", Path), Param::flag("--result-path", Path)]),
            sub("uninstall", Destroy, "Remove an installed subgraph.", &[Param::req("subgraph-path", Path)]),
            sub("list", Navigate, "List installed subgraphs.", &[]),
            sub("show", Navigate, "Show one subgraph's metadata.", &[Param::req("subgraph-path", Path)]),
        ],
        ..Command::new("compute", Extension, S::Compute, Act, "Evaluate and install compute expressions.", &[], Needs::Handler(COMPUTE))
    },
    // Processes
    Command {
        subcommands: &[
            Command {
                notes: &["e.g. process spawn @desktop/host/process/ bash"],
                ..sub(
                    "spawn",
                    Act,
                    "Start a program on a terminal.",
                    &[
                        Param::req("prefix/", Path),
                        Param::req("program", Text),
                        Param::rest("args", Text),
                        Param::flag("--cols", Number),
                        Param::flag("--rows", Number),
                        Param::flag("--idle-ms", Number),
                    ],
                )
            },
            sub(
                "input",
                Act,
                "Type text and Enter (-n: no Enter; \\n \\t \\xHH decoded, \\x03 = Ctrl-C).",
                &[Param::req("path", Path), Param::switch("-n"), Param::rest("text", Text)],
            ),
            sub("resize", Act, "Resize the terminal.", &[Param::req("path", Path), Param::req("cols", Number), Param::req("rows", Number)]),
            sub(
                "signal",
                Destroy,
                "Signal the process; hangup closes a terminal.",
                &[Param::req("path", Path), Param::req("signal", Choice(&["interrupt", "terminate", "hangup", "kill"]))],
            ),
            sub("show", Navigate, "The process record: program, state, how it ended.", &[Param::req("path", Path)]),
            sub("output", Navigate, "What it printed, from a page of its output log.", &[Param::req("path", Path), Param::opt("page", Number)]),
        ],
        ..Command::new("process", Extension, S::Processes, Act, "Programs on a host's terminals.", &[], Needs::Handler(PROCESS))
    },
    // Repositories
    Command {
        subcommands: &[
            sub("list", Navigate, "The repositories a peer's catalog lists.", &[Param::opt("peer", Peer)]),
            sub("log", Navigate, "Its versions, newest first, and who made each.", &[Param::req("id", Text), Param::opt("page", Number)]),
            sub("ls", Navigate, "The files at a version (the head by default) and its bundle name.", &[Param::req("id", Text), Param::opt("version", Hash)]),
            sub("diff", Navigate, "The paths that differ between two versions (to: the head).", &[Param::req("id", Text), Param::req("from", Hash), Param::opt("to", Hash)]),
            sub(
                "create",
                Act,
                "A repository from a directory on this host.",
                &[Param::req("id", Text), Param::req("dir", Text), Param::flag("--prefix", Text), Param::flag("-m", Text)],
            ),
            sub("build", Act, "Build a version from its .entity/build.toml: here when this peer keeps it, else on its peer.", &[Param::req("[peer/]id", Text), Param::opt("version", Hash), Param::flag("--key", Text)]),
            sub("keep", Act, "Keep another peer's repository here, as theirs: a copy now, then kept current.", &[Param::req("peer/id", Text)]),
            sub("drop", Act, "Stop keeping another peer's repository; the copy here stays.", &[Param::req("peer/id", Text)]),
            sub("version-of", Navigate, "Which version a build was handed (workload show's input).", &[Param::req("[peer/]id", Text), Param::req("hex", Hash)]),
            sub("commit", Act, "The directory's files are the next version, exactly.", &[Param::req("id", Text), Param::req("dir", Text), Param::flag("-m", Text)]),
        ],
        ..Command::new("repo", Extension, S::Repositories, Act, "Repositories on this peer: list, read, commit, keep, build.", &[], Needs::Peer)
    },
    // Chat
    Command {
        subcommands: &[
            sub("rooms", Navigate, "The rooms this peer holds: id, title, members.", &[]),
            sub("group", Act, "Start a room with these peers; each finds it with chat shared.", &[Param::req("peer", Peer), Param::rest("peer", Peer), Param::flag("-t", Text)]),
            sub("shared", Navigate, "The rooms a peer shared with this one.", &[Param::req("peer", Peer)]),
            sub("join", Act, "Hold a room a peer shared: our side shared with its members, theirs kept.", &[Param::req("peer/id", Text)]),
            sub("lobby", Act, "Join the lobby room; with peers, they may read it and it is kept from them.", &[Param::rest("peer", Peer)]),
            sub("send", Act, "Write a message into a conversation, a room or a 1:1.", &[Param::req("id", Text), Param::rest("text", Text)]),
        ],
        ..Command::new("chat", Extension, S::Chat, Act, "Group conversations and the lobby room on this peer: start, find, join, send.", &[], Needs::Peer)
    },
    // Builds and jobs
    Command {
        subcommands: &[
            sub("runner", Navigate, "The runner a peer offers for builds, or that it offers none.", &[Param::req("peer", Path)]),
            sub("runs", Navigate, "Every run, failed ones too: the peer's, or one instance's.", &[Param::req("peer|instance", Path)]),
            sub("show", Navigate, "One run: how it ended and every setting it ran under.", &[Param::req("run", Path)]),
            sub("files", Navigate, "The files of a run's output (or input) the peer holds.", &[Param::req("peer", Path), Param::req("hex", Hash)]),
            sub("from", Navigate, "Every run handed that input, e.g. a version's bundle name (repo ls).", &[Param::req("peer", Path), Param::req("hex", Hash)]),
            sub("records", Navigate, "Every build record about an output, by key, with its settings.", &[Param::req("peer", Path), Param::req("hex", Hash)]),
            sub("log", Navigate, "A run's log, live while it runs, from a page on.", &[Param::req("run", Path), Param::opt("from", Number)]),
            sub("cat", Navigate, "One file of a run's output.", &[Param::req("run", Path), Param::req("output", Text), Param::opt("path", Text)]),
            Command {
                notes: &[
                    "A <description-hex> in place of --stack supplies nothing (only the peer's own apply).",
                    "Also: --request, --target, --timeout-ms.",
                ],
                ..sub(
                    "apply",
                    Act,
                    "Describe the stack at <path> and supply both.",
                    &[
                        Param::req("instance", Path),
                        Param::flag("--stack", Path),
                        Param::flag("--source", Text),
                        Param::flag("--format", Text),
                        Param::flag_many("--input", Text),
                        Param::flag("--key", Text),
                    ],
                )
            },
            sub("stop", Destroy, "End the running attempt.", &[Param::req("instance", Path)]),
        ],
        ..Command::new("workload", Extension, S::Builds, Act, "Builds and jobs on a host.", &[], Needs::Handler(WORKLOAD))
    },
    // Windows + session
    Command::new(
        "open",
        Core,
        S::Session,
        Navigate,
        "Spawn a new window (bound to peer if given). Bare `open` lists them.",
        &[Param::opt("window-type", Window), Param::opt("@peer", Peer)],
        Needs::Host("windows"),
    ),
    Command::new("help", Core, S::Session, Navigate, "This list, or one command.", &[Param::opt("verb", Text), Param::opt("sub-op", Text)], Needs::Peer),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatcher::VERBS;

    fn names_and_aliases() -> Vec<&'static str> {
        Registry::shell().words()
    }

    /// The registry and the dispatcher's `VERBS` name the same commands. `VERBS` is what `entity shell`'s
    /// headless gate walks, so a verb missing from either is a verb some face cannot reach.
    #[test]
    fn the_registry_and_the_verbs_table_name_the_same_commands() {
        let reg = Registry::shell();
        for v in VERBS {
            assert!(
                reg.lookup(v).is_some(),
                "`{v}` is dispatched but has no record in SHELL_COMMANDS"
            );
        }
        for c in SHELL_COMMANDS {
            assert!(
                VERBS.contains(&c.name),
                "`{}` has a record but is not in dispatcher::VERBS",
                c.name
            );
        }
    }

    /// Every word the dispatcher's `match` answers is a registered name or alias, and every registered
    /// word is matched there — read from the source, so a verb added to the `match` alone is red.
    #[test]
    fn every_word_the_dispatcher_matches_is_registered_and_back() {
        let src = include_str!("dispatcher.rs");
        let body = src
            .split("let result = match verb {")
            .nth(1)
            .and_then(|s| s.split("_ => return None").next())
            .expect("the dispatcher's match");
        let mut matched: Vec<&str> = Vec::new();
        for line in body.lines() {
            let t = line.trim_start();
            if !t.starts_with('"') {
                continue;
            }
            let Some((pat, _)) = t.split_once("=>") else {
                continue;
            };
            for alt in pat.split('|') {
                matched.push(alt.trim().trim_matches('"'));
            }
        }
        let words = names_and_aliases();
        for m in &matched {
            assert!(
                words.contains(m),
                "the dispatcher matches `{m}`, which no record names"
            );
        }
        for w in &words {
            assert!(
                matched.contains(w),
                "`{w}` is registered but the dispatcher does not match it"
            );
        }
    }

    /// Every sub-op a verb's parser routes is registered — read from each verb's source `match`.
    #[test]
    fn every_sub_op_a_parser_routes_is_registered() {
        let sources: &[(&str, &str)] = &[
            ("inspect", include_str!("verbs/inspect.rs")),
            ("compute", include_str!("verbs/compute.rs")),
            ("bootstrap", include_str!("verbs/bootstrap.rs")),
            ("process", include_str!("verbs/process.rs")),
            ("repo", include_str!("verbs/repo.rs")),
            ("chat", include_str!("verbs/chat.rs")),
            ("workload", include_str!("verbs/workload.rs")),
            ("peer", include_str!("verbs/peer.rs")),
        ];
        let reg = Registry::shell();
        for (verb, src) in sources {
            let c = reg.lookup(verb).unwrap();
            for line in src.lines() {
                let t = line.trim_start();
                // `"name" =>`, `"a" | "b" =>` and `Some("name") =>` — a sub-op arm, not a flag.
                let t = t.strip_prefix("Some(").unwrap_or(t);
                if !t.starts_with('"') || t.starts_with("\"-") || !t.contains("=>") {
                    continue;
                }
                let pat = t
                    .split("=>")
                    .next()
                    .unwrap()
                    .trim_end()
                    .trim_end_matches(')');
                if pat.contains("if ") {
                    continue;
                }
                for alt in pat.split('|') {
                    let w = alt.trim().trim_matches('"');
                    // peer's mode words are a parameter's choices, not sub-ops.
                    if *verb == "peer"
                        && [
                            "frontend",
                            "front",
                            "memory",
                            "mem",
                            "backend-memory",
                            "opfs",
                            "backend-opfs",
                        ]
                        .contains(&w)
                    {
                        continue;
                    }
                    assert!(
                        c.subcommand(w).is_some(),
                        "`{verb} {w}` is routed but not registered"
                    );
                }
            }
        }
    }

    /// Help is derived, so every command and every sub-op has a row — the check the old hand-kept list
    /// passed for `inspect` only because the sentence "To inspect another peer" contains the word.
    #[test]
    fn help_has_a_row_for_every_command_and_sub_op() {
        let text = Registry::shell().help_lines().join("\n");
        for c in SHELL_COMMANDS {
            if c.subcommands.is_empty() {
                assert!(
                    text.contains(&format!("  {}", c.synopsis())),
                    "no help row for `{}`",
                    c.name
                );
            }
            for s in c.subcommands {
                assert!(
                    text.contains(&format!("  {} {}", c.name, s.name)),
                    "no help row for `{} {}`",
                    c.name,
                    s.name
                );
            }
        }
    }

    #[test]
    fn every_summary_is_one_line_and_says_something() {
        fn check(c: &Command, at: &str) {
            assert!(!c.summary.trim().is_empty(), "`{at}` has no summary");
            assert!(
                !c.summary.contains('\n'),
                "`{at}`'s summary is more than one line"
            );
        }
        for c in SHELL_COMMANDS {
            check(c, c.name);
            for s in c.subcommands {
                check(s, &format!("{} {}", c.name, s.name));
            }
        }
    }

    #[test]
    fn a_host_registers_tier_a_and_never_takes_a_name() {
        let mut reg = Registry::shell();
        let clear = Command::new(
            "clear",
            Tier::Application,
            S::Host,
            Navigate,
            "Clear the scrollback.",
            &[],
            Needs::Face("a scrollback"),
        );
        assert_eq!(reg.register(clear), Ok(()));
        assert_eq!(reg.lookup("clear").unwrap().name, "clear");
        assert!(matches!(
            reg.register(clear),
            Err(RegisterError::Taken { word: "clear", .. })
        ));
        let rename = Command {
            aliases: &["remove"],
            ..Command::new(
                "del",
                Tier::Application,
                S::Host,
                Destroy,
                "x",
                &[],
                Needs::Peer,
            )
        };
        assert_eq!(
            reg.register(rename),
            Err(RegisterError::Taken {
                word: "remove",
                by: "rm"
            })
        );
        let core = Command::new("zap", Tier::Core, S::Host, Act, "x", &[], Needs::Peer);
        assert_eq!(
            reg.register(core),
            Err(RegisterError::NotApplication { name: "zap" })
        );
        assert!(reg
            .help_lines()
            .iter()
            .any(|l| l.contains("clear") && l.contains("Clear the scrollback.")));
    }

    #[test]
    fn the_strongest_effect_is_what_a_face_must_assume() {
        let reg = Registry::shell();
        assert_eq!(reg.lookup("peer").unwrap().effect, Navigate);
        assert_eq!(reg.lookup("peer").unwrap().strongest_effect(), Destroy);
        assert_eq!(reg.lookup("pwd").unwrap().strongest_effect(), Navigate);
        assert_eq!(reg.lookup("remove").unwrap().strongest_effect(), Destroy);
    }

    #[test]
    fn completion_offers_verbs_then_sub_ops() {
        let reg = Registry::shell();
        assert_eq!(reg.complete("wor"), vec!["workload"]);
        assert!(reg.complete("").contains(&"pwd"));
        let subs = reg.complete("workload ");
        assert!(subs.contains(&"log") && subs.contains(&"cat") && subs.contains(&"stop"));
        assert_eq!(reg.complete("repo ve"), vec!["version-of"]);
        assert!(reg.complete("cd /x ").is_empty());
    }

    #[test]
    fn help_for_one_command_and_one_sub_op() {
        let reg = Registry::shell();
        let VerbOutput::Listing { sections } = reg.help(&["peer"]).unwrap() else {
            panic!()
        };
        let body = sections[0].entries.join("\n");
        assert!(
            body.contains("effect: destroy (its strongest sub-op)"),
            "{body}"
        );
        assert!(body.contains("peer delete <peer>"), "{body}");
        let VerbOutput::Listing { sections } = reg.help(&["workload", "log"]).unwrap() else {
            panic!()
        };
        assert!(sections[0]
            .entries
            .join("\n")
            .contains("usage: workload log <run> [from]"));
        assert!(reg.help(&["nope"]).is_err());
        assert!(reg.help(&["peer", "nope"]).is_err());
    }

    #[test]
    fn a_synopsis_shows_choices_rests_and_flags() {
        let reg = Registry::shell();
        let p = reg.lookup("process").unwrap().subcommand("signal").unwrap();
        assert_eq!(
            p.synopsis(),
            "signal <path> <interrupt|terminate|hangup|kill>"
        );
        assert_eq!(
            reg.lookup("put").unwrap().synopsis(),
            "put <path> <type> [json]..."
        );
        assert_eq!(
            reg.lookup("tree").unwrap().synopsis(),
            "tree [path] [--depth <n>]"
        );
        let apply = reg.lookup("workload").unwrap().subcommand("apply").unwrap();
        assert!(
            apply.synopsis().contains("[--input <value>]..."),
            "{}",
            apply.synopsis()
        );
    }
}
