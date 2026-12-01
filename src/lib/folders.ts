import type { FolderNode } from "../ipc/types";

export interface FlatFolder {
  id: string;
  name: string;
  depth: number;
}

export interface FlatFolderNode {
  node: FolderNode;
  depth: number;
}

export function findFolder(nodes: FolderNode[], id: string): FolderNode | null {
  for (const n of nodes) {
    if (n.id === id) return n;
    const found = findFolder(n.children, id);
    if (found) return found;
  }
  return null;
}

function subtreeIncludes(node: FolderNode, id: string): boolean {
  return node.id === id || node.children.some((c) => subtreeIncludes(c, id));
}

/** Whether `targetId` is `folderId` itself or lies anywhere below it. */
export function isDescendant(folders: FolderNode[], folderId: string, targetId: string): boolean {
  const node = findFolder(folders, folderId);
  return node !== null && subtreeIncludes(node, targetId);
}

/** The tree in display order, each folder followed by its subtree. */
export function flattenFolderNodes(nodes: FolderNode[], depth = 0): FlatFolderNode[] {
  const out: FlatFolderNode[] = [];
  for (const node of nodes) {
    out.push({ node, depth });
    out.push(...flattenFolderNodes(node.children, depth + 1));
  }
  return out;
}

/** Same order as `flattenFolderNodes`, reduced to what a folder picker shows. */
export function flattenFolders(nodes: FolderNode[]): FlatFolder[] {
  return flattenFolderNodes(nodes).map(({ node, depth }) => ({ id: node.id, name: node.name, depth }));
}
