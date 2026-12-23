//! Delegation tokens (§5.5): authority handed from a principal through a chain of agents, narrowed
//! at every hop, with each hop co-signed by the kernel that saw it.
//!
//! A delegation token is a Biscuit. Its authority block, signed with the minting kernel's token
//! key, names the principal, the first actor, what that actor may do, when the delegation expires
//! and how many times it may be handed on. Every later block is a hop: a third-party block signed
//! by the kernel that saw the current actor hand its authority to the next one. A hop names both
//! actors, the delegator's compartment as that kernel knew it, and optionally narrower grants, an
//! earlier expiry or a lower depth limit.
//!
//! The authority block may also bind authority-bearing arguments to exact values (`bind`): within
//! its grants, such an argument carries the principal's authority whatever its label says. Only
//! the authority block binds; a hop that carries a binding is refused, so no actor can add one.
//!
//! Every block carries facts only, and the verifier, not Datalog, combines them: grants intersect,
//! expiries take the earliest, depth limits all apply, and exposure accumulates; a binding lasts
//! only while the remaining grants cover it. So a block can only narrow what the token allows,
//! and nothing in it runs. Blocks a holder appends without a
//! kernel's signature make the token invalid: in Sanitaire, holders are agents, and agents never
//! hold the authority that delegation hands on.

use std::collections::{BTreeMap, BTreeSet};

use biscuit_auth::{
    Biscuit, BlockBuilder, KeyPair, PublicKey,
    builder::{fact, int, string},
    datalog::SymbolTable,
    format::schema,
};
use sanitaire_schema::{
    ActorClaim, Binding, DelegationFacts, DelegationHop, Grant, Hlc, NodeId, Seiqr,
};

use crate::{
    KernelError,
    blocks::{Block, Envelope, MAX_TEXT, Term, unreadable, writable},
    gate::compartment_name,
    spiffe,
    token::{Opened, crypto, hlc_terms, open, root_key_id, wide},
    value,
};

/// Version of the delegation vocabulary, written into every authority block.
pub const VERSION: &str = "0.1";

/// Most grants one block may carry.
pub const MAX_GRANTS: usize = 64;

/// Most grants that may be left after a hop: eight blocks' worth. Every later hop is compared with
/// each of them, so without a limit a short token could take long to read.
const MAX_GRANTS_LEFT: usize = 8 * MAX_GRANTS;

/// Most bound values an authority block may carry, counted one per value.
pub const MAX_BOUND_VALUES: usize = 256;

/// Longest argument name a binding may name, in bytes.
pub const MAX_ARGUMENT: usize = 128;

/// Highest depth limit a block may set: how many times authority may be handed on after it.
pub const MAX_DEPTH: u32 = 16;

/// Most blocks a delegation token may have: its authority block and one for each time it may be
/// handed on.
const MAX_BLOCKS: usize = 1 + MAX_DEPTH as usize;

/// Longest lifetime a block may give a delegation: seven days, in milliseconds.
pub const MAX_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// The actions a grant may name. `*` stands for all three.
pub const ACTIONS: [&str; 4] = ["call_tool", "request_credential", "mint_credential", "*"];

const AUTHORITY: [&str; 8] = [
    "delegation",
    "principal",
    "actor",
    "issued",
    "expires",
    "max_depth",
    "may",
    "bind",
];
const HOP: [&str; 7] = [
    "hop",
    "delegator",
    "actor",
    "compartment",
    "expires",
    "max_depth",
    "may",
];

/// The keys a verifier trusts.
#[derive(Debug, Clone, Copy)]
pub struct Trust<'a> {
    /// Keys a delegation may be minted with.
    pub roots: &'a [PublicKey],
    /// Keys that may co-sign a hop whose delegator is not in a listed trust domain.
    pub kernels: &'a [PublicKey],
    /// Keys that may co-sign hops, and mint delegations, for each SPIFFE trust domain.
    pub domains: &'a BTreeMap<String, Vec<PublicKey>>,
}

impl Trust<'_> {
    /// Whether `key` may co-sign a hop for anyone at all.
    fn names(&self, key: &schema::PublicKey) -> bool {
        self.kernels
            .iter()
            .chain(self.domains.values().flatten())
            .any(|trusted| trusted.to_proto() == *key)
    }
}

/// What a principal delegates to its first actor.
#[derive(Debug, Clone, Copy)]
pub struct Root<'a> {
    /// The principal.
    pub principal: &'a NodeId,
    /// The first actor.
    pub actor: &'a NodeId,
    /// What the actor may do; at least one grant.
    pub grants: &'a [Grant],
    /// Authority-bearing arguments bound to exact values, each within a grant.
    pub bindings: &'a [Binding],
    /// The minting kernel's causal time.
    pub issued: &'a Hlc,
    /// Expiry, in milliseconds since the Unix epoch.
    pub expires_ms: u64,
    /// How many times the authority may be handed on.
    pub max_depth: u32,
}

/// A hop: the token's current actor hands its authority on to `actor`.
#[derive(Debug, Clone, Copy)]
pub struct Hop<'a> {
    /// The actor receiving the authority.
    pub actor: &'a NodeId,
    /// The co-signing kernel's causal time.
    pub hlc: &'a Hlc,
    /// The delegator's compartment, as the co-signing kernel knows it.
    pub compartment: Seiqr,
    /// Narrower grants; empty keeps the delegator's.
    pub grants: &'a [Grant],
    /// An earlier expiry, in milliseconds since the Unix epoch.
    pub expires_ms: Option<u64>,
    /// A lower limit on further delegation.
    pub max_depth: Option<u32>,
}

fn invalid(message: impl Into<String>) -> KernelError {
    KernelError::InvalidRequest(message.into())
}

fn refused(message: impl Into<String>) -> KernelError {
    KernelError::Crypto(message.into())
}

/// Checks grants a caller asks the kernel to sign. `required` says whether at least one is needed.
///
/// # Errors
/// Fails if there are too many grants, none when one is required, or a grant names an unknown
/// action or a malformed resource pattern.
pub fn check_grants(grants: &[Grant], required: bool) -> Result<(), KernelError> {
    if required && grants.is_empty() {
        return Err(invalid("a delegation needs at least one grant"));
    }
    if grants.len() > MAX_GRANTS {
        return Err(invalid(format!(
            "{} grants; at most {MAX_GRANTS} fit in one block",
            grants.len()
        )));
    }
    for grant in grants {
        if !ACTIONS.contains(&grant.action.as_str()) {
            return Err(invalid(format!(
                "{} is not an action a grant can name (call_tool, request_credential, mint_credential or *)",
                grant.action
            )));
        }
        let star = grant.resource.find('*');
        if grant.resource.is_empty() || star.is_some_and(|at| at + 1 != grant.resource.len()) {
            return Err(invalid(format!(
                "{:?} is not a resource pattern: a node identifier, or a prefix followed by one *",
                grant.resource
            )));
        }
    }
    Ok(())
}

/// Checks bindings: each names an action and resource pattern as a grant does, an argument, and
/// at least one value reference; together they bind at most [`MAX_BOUND_VALUES`] values. With
/// `grants`, each must lie within one of them.
///
/// # Errors
/// Fails, saying why, on the first binding that does not check.
pub fn check_bindings(bindings: &[Binding], grants: Option<&[Grant]>) -> Result<(), KernelError> {
    let values: usize = bindings.iter().map(|binding| binding.values.len()).sum();
    if values > MAX_BOUND_VALUES {
        return Err(invalid(format!(
            "{values} bound values; at most {MAX_BOUND_VALUES} fit in one block"
        )));
    }
    for binding in bindings {
        let as_grant = Grant {
            action: binding.action.clone(),
            resource: binding.resource.clone(),
        };
        check_grants(std::slice::from_ref(&as_grant), false)?;
        if binding.argument.is_empty()
            || binding.argument.len() > MAX_ARGUMENT
            || binding.argument.chars().any(char::is_control)
        {
            return Err(invalid(format!(
                "{:?} is not an argument a binding can name",
                binding.argument
            )));
        }
        if binding.values.is_empty() {
            return Err(invalid(format!(
                "the binding of {} binds no value",
                binding.argument
            )));
        }
        if let Some(bad) = binding
            .values
            .iter()
            .find(|reference| !value::is_reference(reference))
        {
            return Err(invalid(format!("{bad:?} is not a value reference")));
        }
        if let Some(grants) = grants
            && !grants.iter().any(|grant| subsumes(grant, &as_grant))
        {
            return Err(invalid(format!(
                "the binding of {} on {} lies outside every grant",
                binding.argument, binding.resource
            )));
        }
    }
    Ok(())
}

fn bind_fact(binding: &Binding, reference: &str) -> biscuit_auth::builder::Fact {
    fact(
        "bind",
        &[
            string(&binding.action),
            string(&binding.resource),
            string(&binding.argument),
            string(reference),
        ],
    )
}

/// The references of the values that `bindings` bind each argument of `action` on `resource` to.
#[must_use]
pub fn bound<'a>(
    bindings: &'a [Binding],
    action: &str,
    resource: &str,
) -> BTreeMap<&'a str, BTreeSet<&'a str>> {
    let mut bound: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for binding in bindings {
        if (binding.action == "*" || binding.action == action)
            && pattern_covers(&binding.resource, resource)
        {
            bound
                .entry(&binding.argument)
                .or_default()
                .extend(binding.values.iter().map(String::as_str));
        }
    }
    bound
}

fn check_node(node: &NodeId) -> Result<(), KernelError> {
    if node.0.is_empty() {
        return Err(invalid("a node identifier must not be empty"));
    }
    spiffe::parse(&node.0).map_err(invalid)?;
    Ok(())
}

fn check_depth(depth: u32) -> Result<(), KernelError> {
    if depth > MAX_DEPTH {
        return Err(invalid(format!(
            "a depth limit of {depth} is above the most a block may set, {MAX_DEPTH}"
        )));
    }
    Ok(())
}

fn grant_fact(grant: &Grant) -> biscuit_auth::builder::Fact {
    fact("may", &[string(&grant.action), string(&grant.resource)])
}

/// Mints a delegation token: `root.principal` delegates `root.grants` to `root.actor`. `next` is
/// the key pair that will sign the next block; derive it deterministically for reproducible
/// tokens.
///
/// # Errors
/// Fails if a node identifier, grant or limit is invalid, or the token cannot be built or is one
/// that no kernel would read.
pub fn mint(key: &KeyPair, next: &KeyPair, root: &Root<'_>) -> Result<String, KernelError> {
    check_node(root.principal)?;
    check_node(root.actor)?;
    check_grants(root.grants, true)?;
    check_bindings(root.bindings, Some(root.grants))?;
    check_depth(root.max_depth)?;
    let mut builder = Biscuit::builder()
        .root_key_id(root_key_id(&key.public()))
        .fact(fact("delegation", &[string(VERSION)]))
        .map_err(crypto)?
        .fact(fact("principal", &[string(&root.principal.0)]))
        .map_err(crypto)?
        .fact(fact("actor", &[string(&root.actor.0)]))
        .map_err(crypto)?
        .fact(hlc_terms("issued", root.issued)?)
        .map_err(crypto)?
        .fact(fact("expires", &[int(wide(root.expires_ms)?)]))
        .map_err(crypto)?
        .fact(fact("max_depth", &[int(i64::from(root.max_depth))]))
        .map_err(crypto)?;
    for grant in root.grants {
        builder = builder.fact(grant_fact(grant)).map_err(crypto)?;
    }
    for binding in root.bindings {
        for reference in &binding.values {
            builder = builder
                .fact(bind_fact(binding, reference))
                .map_err(crypto)?;
        }
    }
    let token = builder
        .build_with_key_pair(key, SymbolTable::new(), next)
        .map_err(crypto)?
        .to_base64()
        .map_err(crypto)?;
    // Any kernel that trusts this key reads it as this one does, however soon it expires.
    let trust = Trust {
        roots: &[key.public()],
        kernels: &[],
        domains: &BTreeMap::new(),
    };
    verify(&token, &trust, 0, &BTreeSet::new()).map_err(unreadable)?;
    Ok(token)
}

/// Appends a hop to a valid token: its current actor hands the authority on to `hop.actor`. The
/// hop is co-signed with `key`, which `trust` must accept for the delegator. Returns the new token
/// and its facts.
///
/// # Errors
/// Fails if the token does not verify at `now_ms`, its depth is used up, the hop is invalid,
/// `trust` does not accept `key` for the delegator, or no kernel would read the new token.
pub fn delegate(
    token: &str,
    trust: &Trust<'_>,
    now_ms: u64,
    revoked: &BTreeSet<String>,
    key: &KeyPair,
    next: KeyPair,
    hop: &Hop<'_>,
) -> Result<(String, DelegationFacts), KernelError> {
    let (biscuit, parent) = read(token, trust, now_ms, revoked)?;
    if parent.depth_left == 0 {
        return Err(KernelError::Policy(format!(
            "{} may not hand this authority on: its delegation allows no further hops",
            parent.actor.0
        )));
    }
    check_node(hop.actor)?;
    check_grants(hop.grants, false)?;
    if let Some(depth) = hop.max_depth {
        check_depth(depth)?;
    }
    let latest = parent
        .hops
        .last()
        .map_or(&parent.issued, |previous| &previous.hlc);
    if hop.hlc <= latest {
        return Err(invalid(
            "a hop must come after the one before it in causal time",
        ));
    }
    let mut block = BlockBuilder::new()
        .fact(hlc_terms("hop", hop.hlc)?)
        .map_err(crypto)?
        .fact(fact("delegator", &[string(&parent.actor.0)]))
        .map_err(crypto)?
        .fact(fact("actor", &[string(&hop.actor.0)]))
        .map_err(crypto)?
        .fact(fact(
            "compartment",
            &[string(compartment_name(hop.compartment))],
        ))
        .map_err(crypto)?;
    if let Some(expires_ms) = hop.expires_ms {
        block = block
            .fact(fact("expires", &[int(wide(expires_ms)?)]))
            .map_err(crypto)?;
    }
    if let Some(depth) = hop.max_depth {
        block = block
            .fact(fact("max_depth", &[int(i64::from(depth))]))
            .map_err(crypto)?;
    }
    for grant in hop.grants {
        block = block.fact(grant_fact(grant)).map_err(crypto)?;
    }
    let response = biscuit
        .third_party_request()
        .map_err(crypto)?
        .create_block(&key.private(), block)
        .map_err(crypto)?;
    let token = biscuit
        .append_third_party_with_keypair(key.public(), response, next)
        .map_err(crypto)?
        .to_base64()
        .map_err(crypto)?;
    let token = writable(token, MAX_BLOCKS)?;
    // Read the result back, so the caller gets exactly what any verifier will see.
    let facts = verify(&token, trust, now_ms, revoked)?;
    Ok((token, facts))
}

/// Verifies a delegation token at `now_ms` and returns the facts it carries.
///
/// # Errors
/// Fails if a signature is invalid or untrusted, a block is malformed, carries anything but the
/// delegation vocabulary, or was not co-signed by a kernel trusted for its delegator, the chain
/// is broken, a depth limit is exceeded, the delegation has expired, or a block is in `revoked`.
pub fn verify(
    token: &str,
    trust: &Trust<'_>,
    now_ms: u64,
    revoked: &BTreeSet<String>,
) -> Result<DelegationFacts, KernelError> {
    read(token, trust, now_ms, revoked).map(|(_, facts)| facts)
}

fn read(
    token: &str,
    trust: &Trust<'_>,
    now_ms: u64,
    revoked: &BTreeSet<String>,
) -> Result<(Biscuit, DelegationFacts), KernelError> {
    let envelope = Envelope::decode(token, MAX_BLOCKS)?;
    // Whoever holds the token can append blocks to it. They are refused for whom they name as their
    // signer, before any signature is checked and whatever they hold.
    for (index, signer) in envelope.signers() {
        let signer = signer.ok_or_else(|| unsigned(index))?;
        if !trust.names(signer) {
            return Err(refused(format!(
                "block {index} names a co-signer that is not trusted"
            )));
        }
    }
    let Opened {
        biscuit,
        root,
        blocks,
    } = open(envelope, trust.roots)?;
    let revocation_ids = biscuit
        .revocation_identifiers()
        .iter()
        .map(hex::encode)
        .collect::<Vec<_>>();
    if let Some(index) = revocation_ids.iter().position(|id| revoked.contains(id)) {
        return Err(refused(format!(
            "block {index} of the delegation was revoked"
        )));
    }

    if blocks[0].external_key.is_some() {
        return Err(refused(
            "the delegation's authority block is a third-party block",
        ));
    }
    let authority = Facts::of(&blocks[0], 0, &AUTHORITY)?;
    if authority.text("delegation")? != VERSION {
        return Err(refused(format!(
            "the token is not a delegation in vocabulary {VERSION}"
        )));
    }
    let principal = NodeId(authority.text("principal")?);
    if !allowed(&principal, &root, trust, true)? {
        return Err(refused(format!(
            "the key that minted the delegation is not trusted for {}",
            principal.0
        )));
    }
    let issued = authority.hlc("issued")?;
    let mut expires_ms = authority.millis("expires")?;
    let mut limits = vec![(0, authority.depth("max_depth")?)];
    let mut grants = simplify(&authority.grants()?);
    if grants.is_empty() {
        return Err(refused("the delegation grants nothing"));
    }
    let bindings = authority.bindings()?;
    let mut chain = vec![NodeId(authority.text("actor")?)];
    let mut hops = Vec::new();
    let mut latest = issued.clone();

    for (index, block) in blocks.iter().enumerate().skip(1) {
        let signer = block.external_key.ok_or_else(|| unsigned(index))?;
        let hop = Facts::of(block, index, &HOP)?;
        let delegator = NodeId(hop.text("delegator")?);
        let current = chain.last().unwrap_or(&principal);
        if delegator != *current {
            return Err(refused(format!(
                "block {index} hands on authority from {}, but it is with {}",
                delegator.0, current.0
            )));
        }
        if !allowed(&delegator, &signer, trust, false)? {
            return Err(refused(format!(
                "block {index} was co-signed by a kernel not trusted for {}",
                delegator.0
            )));
        }
        let hlc = hop.hlc("hop")?;
        if hlc <= latest {
            return Err(refused(format!(
                "block {index} does not come after the block before it in causal time"
            )));
        }
        latest = hlc.clone();
        let compartment = parse_compartment(&hop.text("compartment")?)
            .ok_or_else(|| refused(format!("block {index} names an unknown compartment")))?;
        if let Some(expiry) = hop.optional_millis("expires")? {
            expires_ms = expires_ms.min(expiry);
        }
        if let Some(depth) = hop.optional_depth("max_depth")? {
            limits.push((index, depth));
        }
        // Both sides simplified at every hop, or the grants that add nothing would multiply.
        let narrower = simplify(&hop.grants()?);
        if !narrower.is_empty() {
            grants = simplify(&meet(&grants, &narrower));
        }
        if grants.len() > MAX_GRANTS_LEFT {
            return Err(refused(format!(
                "block {index} leaves {} grants; at most {MAX_GRANTS_LEFT} are read",
                grants.len()
            )));
        }
        let actor = NodeId(hop.text("actor")?);
        hops.push(DelegationHop {
            delegator,
            actor: actor.clone(),
            hlc,
            compartment,
            signer: signer.to_bytes_hex(),
        });
        chain.push(actor);
    }

    let last = blocks.len() - 1;
    let mut depth_left = MAX_DEPTH;
    for (block, limit) in limits {
        let used = u32::try_from(last - block).unwrap_or(u32::MAX);
        if used > limit {
            return Err(refused(format!(
                "the delegation was handed on {used} times after block {block}, whose limit is {limit}"
            )));
        }
        depth_left = depth_left.min(limit - used);
    }
    if now_ms > expires_ms {
        return Err(refused(format!(
            "the delegation expired at {expires_ms} ms"
        )));
    }
    let exposed = hops.iter().any(|hop| {
        matches!(
            hop.compartment,
            Seiqr::Exposed | Seiqr::Infected | Seiqr::Quarantined
        )
    });
    let act = chain
        .iter()
        .fold(None, |previous: Option<ActorClaim>, actor| {
            Some(ActorClaim {
                sub: actor.clone(),
                act: previous.map(Box::new),
            })
        })
        .ok_or_else(|| refused("the delegation names no actor"))?;
    let facts = DelegationFacts {
        issuer: root.to_bytes_hex(),
        principal,
        actor: chain.last().cloned().unwrap_or_else(|| act.sub.clone()),
        chain,
        hops,
        bindings: narrow(&bindings, &grants)?,
        grants: grants.into_iter().collect(),
        issued,
        expires_ms,
        depth_left,
        exposed,
        revocation_ids,
        act,
    };
    Ok((biscuit, facts))
}

fn unsigned(index: usize) -> KernelError {
    refused(format!(
        "block {index} of the delegation was not co-signed by a kernel"
    ))
}

/// Whether `key` may sign for `node`: one of the keys listed for its SPIFFE trust domain if the
/// domain is listed, and otherwise any key in `trust.kernels` (or, for the root, any root).
fn allowed(
    node: &NodeId,
    key: &PublicKey,
    trust: &Trust<'_>,
    root: bool,
) -> Result<bool, KernelError> {
    if let Some(id) = spiffe::parse(&node.0).map_err(refused)?
        && let Some(keys) = trust.domains.get(id.trust_domain)
    {
        return Ok(keys.contains(key));
    }
    Ok(if root {
        trust.roots.contains(key)
    } else {
        trust.kernels.contains(key)
    })
}

fn parse_compartment(name: &str) -> Option<Seiqr> {
    [
        Seiqr::Susceptible,
        Seiqr::Exposed,
        Seiqr::Infected,
        Seiqr::Quarantined,
        Seiqr::Recovered,
    ]
    .into_iter()
    .find(|compartment| compartment_name(*compartment) == name)
}

/// The facts of one block, checked against the vocabulary it may use.
struct Facts<'a> {
    block: &'a Block,
    index: usize,
}

impl<'a> Facts<'a> {
    fn of(block: &'a Block, index: usize, vocabulary: &[&str]) -> Result<Self, KernelError> {
        for fact in &block.facts {
            if !vocabulary.contains(&fact.name.as_str()) {
                return Err(refused(format!(
                    "block {index} of the delegation carries {}, which the vocabulary does not have",
                    fact.name
                )));
            }
        }
        Ok(Self { block, index })
    }

    fn all(&self, name: &str) -> Vec<&'a [Term]> {
        self.block
            .facts
            .iter()
            .filter(|fact| fact.name == name)
            .map(|fact| fact.terms.as_slice())
            .collect()
    }

    fn optional(&self, name: &str) -> Result<Option<&'a [Term]>, KernelError> {
        match self.all(name).as_slice() {
            [] => Ok(None),
            [terms] => Ok(Some(terms)),
            _ => Err(refused(format!(
                "block {} of the delegation has more than one {name}",
                self.index
            ))),
        }
    }

    fn one(&self, name: &str) -> Result<&'a [Term], KernelError> {
        self.optional(name)?.ok_or_else(|| {
            refused(format!(
                "block {} of the delegation has no {name}",
                self.index
            ))
        })
    }

    fn malformed(&self, name: &str) -> KernelError {
        refused(format!(
            "block {} of the delegation has a malformed {name}",
            self.index
        ))
    }

    fn text(&self, name: &str) -> Result<String, KernelError> {
        match self.one(name)? {
            [Term::Str(text)] => Ok(text.clone()),
            _ => Err(self.malformed(name)),
        }
    }

    fn optional_millis(&self, name: &str) -> Result<Option<u64>, KernelError> {
        self.optional(name)?
            .map(|terms| match terms {
                [Term::Int(value)] => u64::try_from(*value).map_err(|_| self.malformed(name)),
                _ => Err(self.malformed(name)),
            })
            .transpose()
    }

    fn millis(&self, name: &str) -> Result<u64, KernelError> {
        self.one(name)?;
        self.optional_millis(name)?
            .ok_or_else(|| self.malformed(name))
    }

    fn optional_depth(&self, name: &str) -> Result<Option<u32>, KernelError> {
        self.optional_millis(name)?
            .map(|value| {
                u32::try_from(value)
                    .ok()
                    .filter(|depth| *depth <= MAX_DEPTH)
                    .ok_or_else(|| self.malformed(name))
            })
            .transpose()
    }

    fn depth(&self, name: &str) -> Result<u32, KernelError> {
        self.one(name)?;
        self.optional_depth(name)?
            .ok_or_else(|| self.malformed(name))
    }

    fn hlc(&self, name: &str) -> Result<Hlc, KernelError> {
        match self.one(name)? {
            [Term::Int(wall_ms), Term::Int(logical), Term::Str(node)] => Ok(Hlc {
                wall_ms: u64::try_from(*wall_ms).map_err(|_| self.malformed(name))?,
                logical: u32::try_from(*logical).map_err(|_| self.malformed(name))?,
                node: node.clone(),
            }),
            _ => Err(self.malformed(name)),
        }
    }

    fn grants(&self) -> Result<BTreeSet<Grant>, KernelError> {
        let grants = self.all("may");
        if grants.len() > MAX_GRANTS {
            return Err(refused(format!(
                "block {} of the delegation carries more than {MAX_GRANTS} grants",
                self.index
            )));
        }
        let grants = grants
            .into_iter()
            .map(|terms| match terms {
                [Term::Str(action), Term::Str(resource)] => Ok(Grant {
                    action: action.clone(),
                    resource: resource.clone(),
                }),
                _ => Err(self.malformed("may")),
            })
            .collect::<Result<Vec<_>, _>>()?;
        check_grants(&grants, false).map_err(|error| {
            refused(format!(
                "block {} of the delegation has an invalid grant: {error}",
                self.index
            ))
        })?;
        Ok(grants.into_iter().collect())
    }

    /// The authority block's bindings, one per action, resource and argument, values sorted.
    fn bindings(&self) -> Result<Vec<Binding>, KernelError> {
        let facts = self.all("bind");
        if facts.len() > MAX_BOUND_VALUES {
            return Err(refused(format!(
                "block {} of the delegation binds more than {MAX_BOUND_VALUES} values",
                self.index
            )));
        }
        let mut grouped: BTreeMap<(String, String, String), BTreeSet<String>> = BTreeMap::new();
        for terms in facts {
            let [
                Term::Str(action),
                Term::Str(resource),
                Term::Str(argument),
                Term::Str(reference),
            ] = terms
            else {
                return Err(self.malformed("bind"));
            };
            grouped
                .entry((action.clone(), resource.clone(), argument.clone()))
                .or_default()
                .insert(reference.clone());
        }
        let bindings: Vec<Binding> = grouped
            .into_iter()
            .map(|((action, resource, argument), values)| Binding {
                action,
                resource,
                argument,
                values: values.into_iter().collect(),
            })
            .collect();
        check_bindings(&bindings, None).map_err(|error| {
            refused(format!(
                "block {} of the delegation has an invalid binding: {error}",
                self.index
            ))
        })?;
        Ok(bindings)
    }
}

/// The prefix a pattern covers, if it ends in `*`.
fn prefix(pattern: &str) -> Option<&str> {
    pattern.strip_suffix('*')
}

fn pattern_covers(pattern: &str, resource: &str) -> bool {
    prefix(pattern).map_or(pattern == resource, |prefix| resource.starts_with(prefix))
}

/// Whether `grants` allow `action` on `resource`.
#[must_use]
pub fn covers(grants: &[Grant], action: &str, resource: &str) -> bool {
    grants.iter().any(|grant| {
        (grant.action == "*" || grant.action == action) && pattern_covers(&grant.resource, resource)
    })
}

/// The most general grant both `a` and `b` allow, if any. Patterns are exact identifiers or
/// prefixes, so the resources both cover are those of the more specific of the two.
fn meet_one(a: &Grant, b: &Grant) -> Option<Grant> {
    let action = match (a.action.as_str(), b.action.as_str()) {
        ("*", other) | (other, "*") => other,
        (x, y) if x == y => x,
        _ => return None,
    };
    let resource = match (prefix(&a.resource), prefix(&b.resource)) {
        (None, None) => (a.resource == b.resource).then_some(&a.resource),
        (None, Some(within)) => a.resource.starts_with(within).then_some(&a.resource),
        (Some(within), None) => b.resource.starts_with(within).then_some(&b.resource),
        (Some(x), Some(y)) => {
            if x.starts_with(y) {
                Some(&a.resource)
            } else if y.starts_with(x) {
                Some(&b.resource)
            } else {
                None
            }
        }
    }?;
    Some(Grant {
        action: action.to_owned(),
        resource: resource.clone(),
    })
}

/// The grants allowed by both `a` and `b`.
fn meet(a: &BTreeSet<Grant>, b: &BTreeSet<Grant>) -> BTreeSet<Grant> {
    a.iter()
        .flat_map(|x| b.iter().filter_map(move |y| meet_one(x, y)))
        .collect()
}

/// Whether `a` allows everything `b` does.
fn subsumes(a: &Grant, b: &Grant) -> bool {
    (a.action == "*" || a.action == b.action)
        && match (prefix(&a.resource), prefix(&b.resource)) {
            (Some(x), _) => b.resource.starts_with(x),
            (None, None) => a.resource == b.resource,
            (None, Some(_)) => false,
        }
}

/// `bindings` where the remaining `grants` still reach: each narrowed to every grant it meets.
///
/// # Errors
/// Fails if that makes more text of them than the facts of a token may name.
fn narrow(bindings: &[Binding], grants: &BTreeSet<Grant>) -> Result<Vec<Binding>, KernelError> {
    let mut narrowed = BTreeSet::new();
    let mut text = 0_u64;
    for binding in bindings {
        let within = Grant {
            action: binding.action.clone(),
            resource: binding.resource.clone(),
        };
        for grant in grants.iter().filter_map(|grant| meet_one(grant, &within)) {
            let binding = Binding {
                action: grant.action,
                resource: grant.resource,
                argument: binding.argument.clone(),
                values: binding.values.clone(),
            };
            text += [&binding.action, &binding.resource, &binding.argument]
                .into_iter()
                .chain(&binding.values)
                .map(|part| part.len() as u64)
                .sum::<u64>();
            if text > MAX_TEXT {
                return Err(refused(format!(
                    "the delegation's bindings, narrowed to its grants, hold more than {MAX_TEXT} bytes of text"
                )));
            }
            narrowed.insert(binding);
        }
    }
    Ok(narrowed.into_iter().collect())
}

/// `grants` without those that another of them already allows.
fn simplify(grants: &BTreeSet<Grant>) -> BTreeSet<Grant> {
    // Sorted by the text before any `*`, a pattern is followed by everything it covers, without a
    // gap. So whatever covers a grant's resource is still open when the grant's turn comes, each
    // within the one before it.
    let mut sorted = grants
        .iter()
        .map(|grant| match prefix(&grant.resource) {
            Some(start) => (start, false, grant),
            None => (grant.resource.as_str(), true, grant),
        })
        .collect::<Vec<_>>();
    sorted.sort_unstable();
    let mut open: Vec<&Grant> = Vec::new();
    let mut kept = BTreeSet::new();
    for (_, _, grant) in sorted {
        while open
            .last()
            .is_some_and(|outer| !pattern_covers(&outer.resource, &grant.resource))
        {
            open.pop();
        }
        if !open
            .iter()
            .any(|outer| outer.action == "*" || outer.action == grant.action)
        {
            open.push(grant);
            kept.insert(grant.clone());
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::iter;

    use biscuit_auth::Algorithm;
    use proptest::prelude::*;

    use super::*;
    use crate::token::keypair_from_seed;

    fn key(seed: u8) -> KeyPair {
        keypair_from_seed(&[seed; 32]).unwrap()
    }

    fn hlc(wall_ms: u64) -> Hlc {
        Hlc {
            wall_ms,
            logical: 0,
            node: "kernel".into(),
        }
    }

    fn grant(action: &str, resource: &str) -> Grant {
        Grant {
            action: action.into(),
            resource: resource.into(),
        }
    }

    fn node(id: &str) -> NodeId {
        NodeId(id.into())
    }

    struct World {
        kernel: KeyPair,
        roots: Vec<PublicKey>,
        domains: BTreeMap<String, Vec<PublicKey>>,
    }

    impl World {
        fn new() -> Self {
            let kernel = key(1);
            Self {
                roots: vec![kernel.public()],
                kernel,
                domains: BTreeMap::new(),
            }
        }

        fn trust(&self) -> Trust<'_> {
            Trust {
                roots: &self.roots,
                kernels: &self.roots,
                domains: &self.domains,
            }
        }

        fn mint(&self, grants: &[Grant], max_depth: u32) -> String {
            mint(
                &self.kernel,
                &key(100),
                &Root {
                    principal: &node("principal://alice"),
                    actor: &node("spiffe://example.org/agent/a"),
                    grants,
                    bindings: &[],
                    issued: &hlc(1_000),
                    expires_ms: 10_000,
                    max_depth,
                },
            )
            .unwrap()
        }

        fn hop(
            &self,
            token: &str,
            to: &str,
            at: u64,
            grants: &[Grant],
        ) -> Result<String, KernelError> {
            delegate(
                token,
                &self.trust(),
                at,
                &BTreeSet::new(),
                &self.kernel,
                KeyPair::new_with_algorithm(Algorithm::Ed25519),
                &Hop {
                    actor: &node(to),
                    hlc: &hlc(at),
                    compartment: Seiqr::Susceptible,
                    grants,
                    expires_ms: None,
                    max_depth: None,
                },
            )
            .map(|(token, _)| token)
        }

        fn verify(&self, token: &str, at: u64) -> Result<DelegationFacts, KernelError> {
            verify(token, &self.trust(), at, &BTreeSet::new())
        }
    }

    #[test]
    fn a_chain_narrows_at_every_hop_and_reads_as_an_rfc_8693_act_claim() {
        let world = World::new();
        let root = world.mint(
            &[
                grant("call_tool", "tool://repo/*"),
                grant("request_credential", "credential://ci/*"),
            ],
            3,
        );
        let facts = world.verify(&root, 1_500).unwrap();
        assert_eq!(facts.principal, node("principal://alice"));
        assert_eq!(facts.chain, vec![node("spiffe://example.org/agent/a")]);
        assert_eq!(facts.depth_left, 3);
        assert_eq!(facts.revocation_ids.len(), 1);

        let b = world
            .hop(
                &root,
                "spiffe://example.org/agent/b",
                2_000,
                &[grant("*", "tool://repo/read")],
            )
            .unwrap();
        let c = world
            .hop(&b, "spiffe://example.org/agent/c", 3_000, &[])
            .unwrap();
        let facts = world.verify(&c, 3_500).unwrap();
        assert_eq!(facts.actor, node("spiffe://example.org/agent/c"));
        assert_eq!(facts.grants, vec![grant("call_tool", "tool://repo/read")]);
        assert_eq!(facts.depth_left, 1);
        assert_eq!(facts.hops.len(), 2);
        assert!(!facts.exposed);
        assert_eq!(
            serde_json::to_value(&facts.act).unwrap(),
            serde_json::json!({
                "sub": "spiffe://example.org/agent/c",
                "act": {
                    "sub": "spiffe://example.org/agent/b",
                    "act": { "sub": "spiffe://example.org/agent/a" }
                }
            })
        );
        assert!(covers(&facts.grants, "call_tool", "tool://repo/read"));
        assert!(!covers(&facts.grants, "call_tool", "tool://repo/write"));
        assert!(!covers(
            &facts.grants,
            "request_credential",
            "credential://ci/npm"
        ));
    }

    #[test]
    fn depth_and_expiry_bound_the_chain() {
        let world = World::new();
        let root = world.mint(&[grant("*", "*")], 1);
        let b = world.hop(&root, "agent://b", 2_000, &[]).unwrap();
        let error = world.hop(&b, "agent://c", 3_000, &[]).unwrap_err();
        assert!(error.to_string().contains("no further hops"), "{error}");
        let error = world.verify(&b, 10_001).unwrap_err();
        assert!(error.to_string().contains("expired"), "{error}");
        // A hop that sets an earlier expiry ends the delegation then.
        let (short, facts) = delegate(
            &root,
            &world.trust(),
            2_000,
            &BTreeSet::new(),
            &world.kernel,
            key(101),
            &Hop {
                actor: &node("agent://b"),
                hlc: &hlc(2_000),
                compartment: Seiqr::Susceptible,
                grants: &[],
                expires_ms: Some(5_000),
                max_depth: Some(0),
            },
        )
        .unwrap();
        assert_eq!((facts.expires_ms, facts.depth_left), (5_000, 0));
        assert!(world.verify(&short, 5_001).is_err());
        // A hop cannot raise the expiry: the earliest wins.
        let (long, facts) = delegate(
            &root,
            &world.trust(),
            2_000,
            &BTreeSet::new(),
            &world.kernel,
            key(102),
            &Hop {
                actor: &node("agent://b"),
                hlc: &hlc(2_000),
                compartment: Seiqr::Susceptible,
                grants: &[],
                expires_ms: Some(50_000),
                max_depth: None,
            },
        )
        .unwrap();
        assert_eq!(facts.expires_ms, 10_000);
        assert!(world.verify(&long, 10_001).is_err());
    }

    #[test]
    fn exposure_a_kernel_cosigned_cannot_be_stripped() {
        let world = World::new();
        let root = world.mint(&[grant("*", "*")], 4);
        let (tainted, facts) = delegate(
            &root,
            &world.trust(),
            2_000,
            &BTreeSet::new(),
            &world.kernel,
            key(103),
            &Hop {
                actor: &node("agent://b"),
                hlc: &hlc(2_000),
                compartment: Seiqr::Exposed,
                grants: &[],
                expires_ms: None,
                max_depth: None,
            },
        )
        .unwrap();
        assert!(facts.exposed);
        // A clean hop after it does not wash the exposure out.
        let later = world.hop(&tainted, "agent://c", 3_000, &[]).unwrap();
        assert!(world.verify(&later, 3_000).unwrap().exposed);
        // Dropping the tainted block breaks the signature chain: Biscuit binds each block to the
        // one before it, so the token without it does not verify.
        use prost::Message;
        let bytes = Biscuit::from_base64(&later, world.kernel.public())
            .unwrap()
            .to_vec()
            .unwrap();
        let mut decoded = schema::Biscuit::decode(bytes.as_slice()).unwrap();
        assert_eq!(decoded.blocks.len(), 2);
        decoded.blocks.remove(0);
        let mut stripped = Vec::new();
        decoded.encode(&mut stripped).unwrap();
        assert!(Biscuit::from(&stripped, world.kernel.public()).is_err());
    }

    #[test]
    fn blocks_a_holder_appends_or_an_untrusted_kernel_signs_invalidate_the_token() {
        let world = World::new();
        let root = world.mint(&[grant("call_tool", "tool://repo/read")], 4);
        let parsed = Biscuit::from_base64(&root, world.kernel.public()).unwrap();
        // A holder's block, however harmless its facts, is refused.
        let widened = parsed
            .append(
                BlockBuilder::new()
                    .fact(grant_fact(&grant("*", "*")))
                    .unwrap(),
            )
            .unwrap()
            .to_base64()
            .unwrap();
        let error = world.verify(&widened, 1_500).unwrap_err();
        assert!(error.to_string().contains("not co-signed"), "{error}");
        // A hop co-signed by a kernel nobody trusts is refused.
        let mallory = key(9);
        let forged = delegate(
            &root,
            &Trust {
                roots: &world.roots,
                kernels: &[mallory.public()],
                domains: &world.domains,
            },
            2_000,
            &BTreeSet::new(),
            &mallory,
            key(104),
            &Hop {
                actor: &node("agent://b"),
                hlc: &hlc(2_000),
                compartment: Seiqr::Susceptible,
                grants: &[],
                expires_ms: None,
                max_depth: None,
            },
        )
        .unwrap()
        .0;
        let error = world.verify(&forged, 2_000).unwrap_err();
        assert!(error.to_string().contains("not trusted"), "{error}");
        // So is a token minted with an unknown root key.
        let other = World {
            kernel: key(7),
            roots: vec![key(7).public()],
            domains: BTreeMap::new(),
        };
        assert!(
            world
                .verify(&other.mint(&[grant("*", "*")], 1), 1_500)
                .is_err()
        );
    }

    #[test]
    fn a_block_that_no_trusted_kernel_signed_is_refused_unread() {
        let world = World::new();
        let root = world.mint(&[grant("*", "*")], 4);
        let token = Biscuit::from_base64(&root, world.kernel.public()).unwrap();
        // Read, either block would be refused for its rule.
        let rule = || {
            BlockBuilder::new()
                .rule(biscuit_auth::builder::rule(
                    "may",
                    &[string("*"), string("*")],
                    &[biscuit_auth::builder::pred("actor", &[string("x")])],
                ))
                .unwrap()
        };
        let appended = token.append(rule()).unwrap().to_base64().unwrap();
        let error = world.verify(&appended, 1_500).unwrap_err().to_string();
        assert!(
            error.contains("block 1") && error.contains("not co-signed"),
            "{error}"
        );
        let mallory = key(9);
        let response = token
            .third_party_request()
            .unwrap()
            .create_block(&mallory.private(), rule())
            .unwrap();
        let signed = token
            .append_third_party(mallory.public(), response)
            .unwrap()
            .to_base64()
            .unwrap();
        let error = world.verify(&signed, 1_500).unwrap_err().to_string();
        assert!(
            error.contains("block 1") && error.contains("not trusted"),
            "{error}"
        );
        // A kernel's own signature on it does not make the rule acceptable.
        let response = token
            .third_party_request()
            .unwrap()
            .create_block(&world.kernel.private(), rule())
            .unwrap();
        let cosigned = token
            .append_third_party(world.kernel.public(), response)
            .unwrap()
            .to_base64()
            .unwrap();
        let error = world.verify(&cosigned, 1_500).unwrap_err().to_string();
        assert!(error.contains("facts only"), "{error}");
    }

    #[test]
    fn a_delegation_has_a_block_for_each_hop_and_is_issued_only_if_it_reads_back() {
        let world = World::new();
        let root = world.mint(&[grant("*", "*")], 4);
        let mut appended = Biscuit::from_base64(&root, world.kernel.public()).unwrap();
        for _ in 0..=MAX_DEPTH {
            appended = appended.append(BlockBuilder::new()).unwrap();
        }
        let error = world
            .verify(&appended.to_base64().unwrap(), 1_500)
            .unwrap_err()
            .to_string();
        assert!(error.contains("18 blocks; at most 17"), "{error}");

        let long = [grant("*", &format!("tool://{}", "x".repeat(512 * 1024)))];
        let minted = mint(
            &world.kernel,
            &key(113),
            &Root {
                principal: &node("principal://alice"),
                actor: &node("agent://a"),
                grants: &long,
                bindings: &[],
                issued: &hlc(1_000),
                expires_ms: 10_000,
                max_depth: 4,
            },
        );
        for issued in [minted, world.hop(&root, "agent://b", 2_000, &long)] {
            let error = issued.unwrap_err();
            assert!(
                matches!(&error, KernelError::InvalidRequest(message) if message.contains("characters long")),
                "{error}"
            );
        }
    }

    #[test]
    fn grants_that_no_longer_matter_do_not_add_up_along_a_chain() {
        let world = World::new();
        // Every hop grants two actions on everything, and all three on a few resources of its own.
        // What another hop leaves of the latter adds nothing to the former.
        let grants = |hop: u32| {
            ["call_tool", "request_credential"]
                .iter()
                .map(|action| grant(action, "tool://*"))
                .chain((0..8).map(|i| grant("*", &format!("tool://{hop}/{i}"))))
                .collect::<Vec<_>>()
        };
        let binding = Binding {
            action: "call_tool".to_owned(),
            resource: "tool://*".to_owned(),
            argument: "to".to_owned(),
            values: vec![crate::value::reference(&serde_json::json!("boss@example.com")).unwrap()],
        };
        let mut token = mint(
            &world.kernel,
            &key(111),
            &Root {
                principal: &node("principal://alice"),
                actor: &node("agent://0"),
                grants: &grants(0),
                bindings: std::slice::from_ref(&binding),
                issued: &hlc(1_000),
                expires_ms: 10_000,
                max_depth: MAX_DEPTH,
            },
        )
        .unwrap();
        for hop in 1..=MAX_DEPTH {
            let at = 1_000 + u64::from(hop);
            token = world
                .hop(&token, &format!("agent://{hop}"), at, &grants(hop))
                .unwrap();
        }
        let facts = world.verify(&token, 5_000).unwrap();
        assert_eq!(facts.hops.len(), 16);
        let left = ["call_tool", "request_credential"].map(|action| grant(action, "tool://*"));
        assert_eq!(facts.grants, left);
        assert_eq!(facts.bindings, vec![binding]);
    }

    #[test]
    fn a_hop_leaves_only_as_many_grants_as_a_verifier_reads() {
        let world = World::new();
        // `whole` patterns for every action, and `single` for one, each in the hop's own area.
        let own = |area: &str, whole: usize, single: usize| {
            (0..whole + single)
                .map(|n| {
                    let action = if n < whole { "*" } else { "call_tool" };
                    grant(action, &format!("tool://{area}/{n}"))
                })
                .chain(
                    ["a", "b", "c"]
                        .iter()
                        .filter(|other| **other != area)
                        .map(|other| grant("*", &format!("tool://{other}/*"))),
                )
                .collect::<Vec<_>>()
        };
        // The three actions one by one, so that each pattern a hop adds leaves three grants.
        let actions = ACTIONS[..3]
            .iter()
            .map(|action| grant(action, "tool://*"))
            .collect::<Vec<_>>();
        let token = world.mint(&actions, 4);
        let token = world
            .hop(&token, "agent://1", 2_000, &own("a", 62, 0))
            .unwrap();
        let token = world
            .hop(&token, "agent://2", 2_001, &own("b", 62, 0))
            .unwrap();
        assert_eq!(world.verify(&token, 2_001).unwrap().grants.len(), 375);
        let full = world
            .hop(&token, "agent://3", 2_002, &own("c", 46, 2))
            .unwrap();
        assert_eq!(world.verify(&full, 2_002).unwrap().grants.len(), 512);
        let error = world
            .hop(&token, "agent://3", 2_002, &own("c", 46, 3))
            .unwrap_err()
            .to_string();
        assert!(error.contains("block 3 leaves 513 grants"), "{error}");
    }

    #[test]
    fn bindings_are_narrowed_only_as_far_as_a_verifier_reads() {
        let world = World::new();
        let binding = Binding {
            action: "*".to_owned(),
            resource: "tool://*".to_owned(),
            argument: "to".to_owned(),
            values: (0..MAX_BOUND_VALUES)
                .map(|n| crate::value::reference(&serde_json::json!(n)).unwrap())
                .collect(),
        };
        let root = mint(
            &world.kernel,
            &key(112),
            &Root {
                principal: &node("principal://alice"),
                actor: &node("agent://0"),
                grants: &[grant("*", "tool://*")],
                bindings: &[binding],
                issued: &hlc(1_000),
                expires_ms: 10_000,
                max_depth: MAX_DEPTH,
            },
        )
        .unwrap();
        let each = |area: &str| {
            (0..48)
                .map(|n| grant("*", &format!("tool://{area}/{n}")))
                .collect::<Vec<_>>()
        };
        let actions = ACTIONS[..3]
            .iter()
            .map(|action| grant(action, "tool://*"))
            .collect::<Vec<_>>();
        let token = world.hop(&root, "agent://1", 1_001, &actions).unwrap();
        // 49 resources for each of the three actions, and every value bound for each of them.
        let mut grants = each("a");
        grants.push(grant("*", "tool://b/*"));
        let token = world.hop(&token, "agent://2", 1_002, &grants).unwrap();
        let facts = world.verify(&token, 1_002).unwrap();
        assert_eq!((facts.grants.len(), facts.bindings.len()), (147, 147));
        // With 96 resources the bindings would hold 5 MiB, so no kernel signs that hop.
        let mut grants = each("b");
        grants.push(grant("*", "tool://a/*"));
        let error = world
            .hop(&token, "agent://3", 1_003, &grants)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("bindings") && error.contains("4194304 bytes"),
            "{error}"
        );

        // Nor does a kernel mint such a token. One grant covers the bindings, and the others, for
        // every action, each lie within it.
        let area = format!("tool://{}", "x".repeat(400));
        let grants = iter::once(grant("call_tool", &format!("{area}*")))
            .chain((1..MAX_GRANTS).map(|n| grant("*", &format!("{area}/{n}/*"))))
            .collect::<Vec<_>>();
        let bindings = (0..MAX_BOUND_VALUES)
            .map(|n| Binding {
                action: "call_tool".to_owned(),
                resource: format!("{area}*"),
                argument: format!("argument-{n}"),
                values: vec![crate::value::reference(&serde_json::json!(n)).unwrap()],
            })
            .collect::<Vec<_>>();
        let minted = |bindings: &[Binding]| {
            mint(
                &world.kernel,
                &key(114),
                &Root {
                    principal: &node("principal://alice"),
                    actor: &node("agent://0"),
                    grants: &grants,
                    bindings,
                    issued: &hlc(1_000),
                    expires_ms: 10_000,
                    max_depth: MAX_DEPTH,
                },
            )
        };
        let half = minted(&bindings[..128]).unwrap();
        assert_eq!(
            world.verify(&half, 1_000).unwrap().bindings.len(),
            128 * MAX_GRANTS
        );
        let error = minted(&bindings).unwrap_err();
        assert!(
            matches!(&error, KernelError::InvalidRequest(message) if message.contains("4194304 bytes")),
            "{error}"
        );
    }

    #[test]
    fn a_cosigned_hop_cannot_be_grafted_onto_another_token() {
        let world = World::new();
        let first =
            Biscuit::from_base64(world.mint(&[grant("*", "*")], 4), world.kernel.public()).unwrap();
        let second = Biscuit::from_base64(
            mint(
                &world.kernel,
                &key(106),
                &Root {
                    principal: &node("principal://alice"),
                    actor: &node("spiffe://example.org/agent/a"),
                    grants: &[grant("*", "*")],
                    bindings: &[],
                    issued: &hlc(1_001),
                    expires_ms: 10_000,
                    max_depth: 4,
                },
            )
            .unwrap(),
            world.kernel.public(),
        )
        .unwrap();
        let hop = BlockBuilder::new()
            .fact(hlc_terms("hop", &hlc(2_000)).unwrap())
            .unwrap()
            .fact(fact("delegator", &[string("spiffe://example.org/agent/a")]))
            .unwrap()
            .fact(fact("actor", &[string("agent://b")]))
            .unwrap()
            .fact(fact("compartment", &[string("susceptible")]))
            .unwrap();
        // The kernel co-signs a hop for the first token: its signature covers that token's last
        // block, so the hop does not verify on the second.
        let response = first
            .third_party_request()
            .unwrap()
            .create_block(&world.kernel.private(), hop)
            .unwrap();
        let grafted = second
            .append_third_party_with_keypair(world.kernel.public(), response, key(107))
            .and_then(|token| token.to_base64());
        if let Ok(grafted) = grafted {
            assert!(world.verify(&grafted, 2_000).is_err());
        }
    }

    #[test]
    fn only_the_principal_binds_values_and_a_hop_that_tries_is_refused() {
        let world = World::new();
        let reference = crate::value::reference(&serde_json::json!("boss@example.com")).unwrap();
        let binding = Binding {
            action: "call_tool".to_owned(),
            resource: "tool://mail/*".to_owned(),
            argument: "to".to_owned(),
            values: vec![reference.clone()],
        };
        let root = mint(
            &world.kernel,
            &key(108),
            &Root {
                principal: &node("principal://alice"),
                actor: &node("spiffe://example.org/agent/a"),
                grants: &[grant("call_tool", "tool://mail/*")],
                bindings: std::slice::from_ref(&binding),
                issued: &hlc(1_001),
                expires_ms: 10_000,
                max_depth: 4,
            },
        )
        .unwrap();
        assert_eq!(world.verify(&root, 1_500).unwrap().bindings, vec![binding]);
        // A hop the kernel co-signs, but which carries a binding: no actor may add one.
        let token = Biscuit::from_base64(&root, world.kernel.public()).unwrap();
        let hop = BlockBuilder::new()
            .fact(hlc_terms("hop", &hlc(2_000)).unwrap())
            .unwrap()
            .fact(fact("delegator", &[string("spiffe://example.org/agent/a")]))
            .unwrap()
            .fact(fact("actor", &[string("agent://b")]))
            .unwrap()
            .fact(fact("compartment", &[string("exposed")]))
            .unwrap()
            .fact(fact(
                "bind",
                &[
                    string("call_tool"),
                    string("tool://mail/*"),
                    string("to"),
                    string(&crate::value::reference(&serde_json::json!("attacker@evil")).unwrap()),
                ],
            ))
            .unwrap();
        let response = token
            .third_party_request()
            .unwrap()
            .create_block(&world.kernel.private(), hop)
            .unwrap();
        let forged = token
            .append_third_party_with_keypair(world.kernel.public(), response, key(109))
            .unwrap()
            .to_base64()
            .unwrap();
        let error = world.verify(&forged, 2_500).unwrap_err().to_string();
        assert!(error.contains("carries bind"), "{error}");
        // Nor may the principal bind a value reference that is not one, or outside its grants.
        for (values, resource) in [
            (vec!["sha256:nothex".to_owned()], "tool://mail/*"),
            (vec![reference], "tool://repo/*"),
        ] {
            let bad = Binding {
                values,
                resource: resource.to_owned(),
                ..binding_template()
            };
            assert!(
                mint(
                    &world.kernel,
                    &key(110),
                    &Root {
                        principal: &node("principal://alice"),
                        actor: &node("spiffe://example.org/agent/a"),
                        grants: &[grant("call_tool", "tool://mail/*")],
                        bindings: &[bad],
                        issued: &hlc(1_001),
                        expires_ms: 10_000,
                        max_depth: 4,
                    },
                )
                .is_err()
            );
        }
    }

    fn binding_template() -> Binding {
        Binding {
            action: "call_tool".to_owned(),
            resource: "tool://mail/*".to_owned(),
            argument: "to".to_owned(),
            values: Vec::new(),
        }
    }

    #[test]
    fn a_trust_domain_listed_with_its_keys_accepts_hops_only_from_them() {
        let mut world = World::new();
        let partner = key(2);
        world.roots.push(partner.public());
        // Only the partner kernel may co-sign for example.org.
        world
            .domains
            .insert("example.org".into(), vec![partner.public()]);
        let root = world.mint(&[grant("*", "*")], 4);
        // The local kernel's own hop for spiffe://example.org/agent/a is refused...
        let error = world.hop(&root, "agent://b", 2_000, &[]).unwrap_err();
        assert!(error.to_string().contains("not trusted"), "{error}");
        // ...and the partner's is accepted.
        let (token, facts) = delegate(
            &root,
            &world.trust(),
            2_000,
            &BTreeSet::new(),
            &partner,
            key(105),
            &Hop {
                actor: &node("agent://b"),
                hlc: &hlc(2_000),
                compartment: Seiqr::Susceptible,
                grants: &[],
                expires_ms: None,
                max_depth: None,
            },
        )
        .unwrap();
        assert_eq!(facts.hops[0].signer, partner.public().to_bytes_hex());
        assert!(world.verify(&token, 2_000).is_ok());
    }

    #[test]
    fn revoking_a_block_refuses_every_token_that_contains_it() {
        let world = World::new();
        let root = world.mint(&[grant("*", "*")], 4);
        let b = world.hop(&root, "agent://b", 2_000, &[]).unwrap();
        let c = world.hop(&b, "agent://c", 3_000, &[]).unwrap();
        let b_block = world.verify(&b, 3_000).unwrap().revocation_ids[1].clone();
        let revoked = BTreeSet::from([b_block]);
        for token in [&b, &c] {
            let error = verify(token, &world.trust(), 3_000, &revoked).unwrap_err();
            assert!(error.to_string().contains("block 1"), "{error}");
        }
        assert!(verify(&root, &world.trust(), 3_000, &revoked).is_ok());
    }

    #[test]
    fn a_provenance_token_is_not_a_delegation() {
        let world = World::new();
        let label = sanitaire_schema::Label {
            integrity: sanitaire_schema::Integrity::Trusted,
            confidentiality: sanitaire_schema::Confidentiality::Public,
            origins: BTreeSet::new(),
            endorsements: Vec::new(),
        };
        let provenance =
            crate::token::mint(&world.kernel, &node("agent://a"), &label, &hlc(1)).unwrap();
        let error = world.verify(&provenance, 2).unwrap_err();
        assert!(error.to_string().contains("vocabulary"), "{error}");
        let delegation = world.mint(&[grant("*", "*")], 1);
        let error = crate::token::verify(&delegation, &world.roots, &world.roots).unwrap_err();
        assert!(error.to_string().contains("delegation"), "{error}");
    }

    #[test]
    fn grants_signed_by_a_kernel_are_checked_like_a_callers() {
        for grants in [
            vec![grant("delete", "tool://x")],
            vec![grant("call_tool", "")],
            vec![grant("call_tool", "tool://*/x")],
        ] {
            assert!(check_grants(&grants, true).is_err(), "{grants:?}");
        }
        assert!(check_grants(&[], true).is_err());
        assert!(check_grants(&[], false).is_ok());
        assert!(
            check_grants(
                &[grant("*", "*"), grant("mint_credential", "credential://x")],
                true
            )
            .is_ok()
        );
    }

    fn arb_grant() -> impl Strategy<Value = Grant> {
        let action = prop::sample::select(ACTIONS.to_vec());
        let resource = prop_oneof![
            Just("*".to_owned()),
            "[ab]{0,3}".prop_map(|prefix| format!("tool://{prefix}*")),
            "[ab]{0,3}".prop_map(|rest| format!("tool://{rest}")),
        ];
        (action, resource).prop_map(|(action, resource)| Grant {
            action: action.to_owned(),
            resource,
        })
    }

    proptest! {
        /// Meeting two grant sets allows exactly what both allow, and simplifying changes nothing.
        #[test]
        fn meeting_grants_is_intersection(
            a in prop::collection::btree_set(arb_grant(), 1..5),
            b in prop::collection::btree_set(arb_grant(), 1..5),
            action in prop::sample::select(vec!["call_tool", "request_credential", "mint_credential"]),
            rest in "[ab]{0,4}",
        ) {
            let resource = format!("tool://{rest}");
            let both = simplify(&meet(&a, &b)).into_iter().collect::<Vec<_>>();
            // Simplified before they meet or not, the result is the same.
            let simple = simplify(&a);
            prop_assert_eq!(&simplify(&meet(&simple, &simplify(&b))).into_iter().collect::<Vec<_>>(), &both);
            let simple = simple.into_iter().collect::<Vec<_>>();
            let a = a.into_iter().collect::<Vec<_>>();
            let b = b.into_iter().collect::<Vec<_>>();
            prop_assert_eq!(
                covers(&both, action, &resource),
                covers(&a, action, &resource) && covers(&b, action, &resource)
            );
            prop_assert_eq!(covers(&simple, action, &resource), covers(&a, action, &resource));
        }

        /// Simplifying keeps exactly the grants that no other grant covers.
        #[test]
        fn simplifying_drops_only_what_another_grant_covers(
            grants in prop::collection::btree_set(arb_grant(), 0..12),
        ) {
            let kept = grants
                .iter()
                .filter(|grant| !grants.iter().any(|other| other != *grant && subsumes(other, grant)))
                .cloned()
                .collect::<BTreeSet<_>>();
            prop_assert_eq!(simplify(&grants), kept);
        }

        /// However hops narrow it, a chain never allows what its root did not.
        #[test]
        fn a_hop_never_widens_the_authority(
            root in prop::collection::vec(arb_grant(), 1..4),
            narrowing in prop::collection::vec(prop::collection::vec(arb_grant(), 0..3), 1..4),
            action in prop::sample::select(vec!["call_tool", "request_credential", "mint_credential"]),
            rest in "[ab]{0,4}",
        ) {
            let world = World::new();
            let mut token = world.mint(&root, MAX_DEPTH);
            for (step, grants) in narrowing.iter().enumerate() {
                let at = 2_000 + u64::try_from(step).unwrap() * 10;
                token = world.hop(&token, &format!("agent://{step}"), at, grants).unwrap();
            }
            let facts = world.verify(&token, 5_000).unwrap();
            let resource = format!("tool://{rest}");
            let allowed = covers(&root, action, &resource)
                && narrowing.iter().all(|grants| grants.is_empty() || covers(grants, action, &resource));
            prop_assert_eq!(covers(&facts.grants, action, &resource), allowed);
        }
    }
}
