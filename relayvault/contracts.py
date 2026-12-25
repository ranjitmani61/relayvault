"""Public checkpoint requests. Importing schemas must never open a vault."""

from pydantic import BaseModel, ConfigDict, Field

MAX_BYTES = 2_000_000
HTTP_BYTES = 2_100_000
CONTEXT_ARTIFACT = "relayvault-context.v1.json"


class StrictRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Continuity(StrictRequest):
    """Optional resume notes. Record claims and their provenance, never permissions."""

    completed: list[str] = Field(default_factory=list)
    constraints: list[str] = Field(default_factory=list)
    checks: list[str] = Field(default_factory=list, description="Commands and observed results")
    risks: list[str] = Field(default_factory=list)
    environment: list[str] = Field(default_factory=list)
    approvals: list[str] = Field(default_factory=list, description="Pending human decisions")
    evidence: list[str] = Field(default_factory=list, description="Revision, files and evidence sources")
    open_questions: list[str] = Field(default_factory=list)


class CommitCheckpointRequest(StrictRequest):
    workspace_id: str
    source_model: str = Field(description="Self-reported producer identifier")
    objective: str = Field(min_length=1, description="Current goal and exact problem statement")
    locked_decisions: list[str] = Field(default_factory=list)
    failed_approaches: list[str] = Field(default_factory=list)
    artifacts: dict[str, str] = Field(
        default_factory=dict, description="Relative labels and text, never fetched"
    )
    next_steps: list[str] = Field(default_factory=list)
    branch: str = "main"
    parent_hash: str | None = Field(default=None, description="Explicit lineage, including forks")
    expected_head: str | None = Field(
        default=None, description="Require this current branch hash or 'absent' for a new branch"
    )
    context: Continuity | None = None


class CheckoutHandoffRequest(StrictRequest):
    workspace_id: str
    branch: str = "main"
    commit_hash: str | None = Field(
        default=None, description="Exact revision within workspace, overrides branch"
    )
    target_model: str | None = None
    compact: bool = Field(
        default=False, description="Omit duplicated prompt and detailed lineage, still verify ancestors"
    )


class RehydrateRequest(StrictRequest):
    workspace_id: str
    text_with_vault_tokens: str


class HistoryRequest(StrictRequest):
    workspace_id: str
    branch: str | None = None
    limit: int = 10
