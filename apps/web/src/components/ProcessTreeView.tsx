import React, { useState } from "react";
import type { ProcessTreeNode } from "../types";
import { ExpandMorph } from "./MotionPrimitives";

function TreeNodeRow({ node, depth }: { node: ProcessTreeNode; depth: number }): React.ReactElement {
  const [open, setOpen] = useState<boolean>(depth < 1);
  const hasChildren = node.children.length > 0;

  return (
    <div className={depth > 0 ? "vg-tree-indent vg-stack-sm" : "vg-row-divider vg-stack-sm"}>
      <div className="vg-flex-between">
        <div className="vg-toolbar">
          {hasChildren && (
            <button
              type="button"
              data-testid="proc.tree_toggle"
              aria-expanded={open}
              title={open ? `Collapse child processes of ${node.name}` : `Expand ${node.children.length} child process(es)`}
              onClick={(): void => setOpen((prev) => !prev)}
            >
              {open ? "Hide" : `Children (${node.children.length})`}
            </button>
          )}
          <strong>{node.name}</strong>
          <span className="vg-mono vg-muted-xs">PID {node.pid}</span>
          {node.is_critical && (
            <span className="vg-badge" data-tone="clean">
              Critical OS Protected
            </span>
          )}
        </div>
      </div>
      {hasChildren && (
        <ExpandMorph open={open}>
          <div className="vg-stack-sm">
            {node.children.slice(0, 20).map((child) => (
              <TreeNodeRow key={`${child.pid}-${child.name}`} node={child} depth={depth + 1} />
            ))}
          </div>
        </ExpandMorph>
      )}
    </div>
  );
}

export function ProcessTreeView({ nodes }: { nodes: ProcessTreeNode[] }): React.ReactElement {
  if (nodes.length === 0) {
    return (
      <p className="vg-muted-sm ui-selectable-text">
        No process tree hierarchy available for the current filter.
      </p>
    );
  }
  return (
    <div className="vg-stack-sm">
      {nodes.slice(0, 24).map((root) => (
        <TreeNodeRow key={`${root.pid}-${root.name}`} node={root} depth={0} />
      ))}
    </div>
  );
}
