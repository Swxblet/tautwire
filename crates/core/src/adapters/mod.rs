//! Isolated parser adapters (SPEC rule 3): every external type is
//! translated here to the IR and never escapes this module.

pub mod bind9;
pub mod compose;
pub mod env;
pub mod nginx;

use crate::ir::{Diagnostic, IrEdge, IrNode};

#[derive(Debug, Default)]
pub struct AdapterOutput {
    pub nodes: Vec<IrNode>,
    pub edges: Vec<LocalEdge>,
    pub diagnostics: Vec<Diagnostic>,
}

pub type LocalEdge = (usize, usize, IrEdge);

impl AdapterOutput {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_node(&mut self, node: IrNode) -> usize {
        self.nodes.push(node);
        self.nodes.len() - 1
    }

    pub fn push_edge(&mut self, from: usize, to: usize, edge: IrEdge) {
        self.edges.push((from, to, edge));
    }
}
