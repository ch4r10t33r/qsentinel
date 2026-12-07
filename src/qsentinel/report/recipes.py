"""A finding's remediation recipe as lines of plain text, shared by the report, the dashboard and the backlog."""

from __future__ import annotations

from ..models import STACKS, Recipe


def key(recipe: Recipe) -> tuple[str, tuple[str, ...]]:
    """Findings with the same recipe for the same stacks share one rendering."""
    return recipe.id, tuple(recipe.stacks)


def merged(found: list[Recipe | None]) -> list[Recipe]:
    """One recipe per id, in first-seen order, with the stacks of every finding that carries it, in the usual
    stack order: findings seen in different stacks share one rendering instead of repeating the recipe."""
    out: dict[str, Recipe] = {}
    for r in found:
        if r is None:
            continue
        if r.id not in out:
            out[r.id] = r.model_copy(update={"stacks": dict(r.stacks)})
        else:
            stacks = out[r.id].stacks | r.stacks
            out[r.id].stacks = {s: stacks[s] for s in STACKS if s in stacks}
    return list(out.values())


def heading(recipe: Recipe) -> str:
    """The recipe's title, with the stacks it gives steps for when it gives them for some only."""
    some = recipe.stacks and len(recipe.stacks) < len(STACKS)
    return recipe.title + (f" ({', '.join(STACKS[s] for s in recipe.stacks)})" if some else "")


def lines(recipe: Recipe) -> list[str]:
    """Target, steps, one line per stack, the transition notes and the sources, each line standing alone."""
    out = [f"Target: {recipe.target}"]
    if not recipe.pq_path:
        out.append("No post-quantum path yet: keep the classical algorithm, marked TODO(pqc), and do the following.")
    if recipe.steps:
        out.append(recipe.steps)
    sources = list(recipe.sources)
    for name, fix in recipe.stacks.items():
        text = f"{STACKS[name]}: " + ("no post-quantum path yet. " if not fix.pq_path else "")
        text += f"needs {'; '.join(fix.minimum)}. " if fix.minimum else ""
        text += f"Remove: {'; '.join(fix.remove)}. " if fix.remove else ""
        out.append(text + fix.steps)
        sources += [s for s in fix.sources if s not in sources]
    out += [f"Transition: {t}" for t in recipe.transition]
    out.append(f"Sources: {', '.join(sources)}")
    return out
