import React, { useEffect, useMemo, useState } from "react";
import * as api from "../api/client";
import { Contact, Task, TaskStatus } from "../types";
import "./BattlePlanView.css";

const today = new Date();
const isoDate = (value: Date) => value.toISOString().slice(0, 10);
const tomorrow = new Date(today);
tomorrow.setDate(today.getDate() + 1);

const initialDraft = {
  title: "",
  description: "",
  location: "",
  contact_name: "",
  contact_phone: "",
  scheduled_for: isoDate(today),
};

const toApiDateTime = (value: string): string | undefined => {
  if (!value) return undefined;

  const normalized = value.length === 10 ? `${value}T09:00:00` : value;
  const parsed = new Date(normalized);
  if (Number.isNaN(parsed.getTime())) return undefined;

  return parsed.toISOString();
};

const isPersonalTask = (task: Task, currentDeskId: string): boolean => {
  return (
    !task.assigned_to_desk_id ||
    task.assigned_to_desk_id === task.created_by_desk_id ||
    task.assigned_to_desk_id === currentDeskId
  );
};

const getTaskStatusLabel = (task: Task, currentDeskId: string): string => {
  if (isPersonalTask(task, currentDeskId)) {
    return "Me";
  }

  if (task.status === "proposed") {
    return `Proposed to ${task.assigned_to_desk_id ?? "recipient"}`;
  }

  if (task.status === "accepted") {
    return `Accepted by ${task.assigned_to_desk_id ?? "recipient"}`;
  }

  if (task.status === "rejected") {
    return `Rejected by ${task.assigned_to_desk_id ?? "recipient"}`;
  }

  return task.status;
};

export default function BattlePlanView({
  deskId = "desk-primary",
  contacts = [],
}: {
  deskId?: string;
  contacts?: Contact[];
}) {
  const [selectedDate, setSelectedDate] = useState(isoDate(today));
  const [tasks, setTasks] = useState<Task[]>([]);
  const [draft, setDraft] = useState(initialDraft);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedTaskIds, setExpandedTaskIds] = useState<string[]>([]);
  const [isQuickAddOpen, setIsQuickAddOpen] = useState(false);
  const [taskSendTargets, setTaskSendTargets] = useState<Record<string, string>>({});
  const [taskContactSearch, setTaskContactSearch] = useState<Record<string, string>>({});
  const [taskContactPickerOpen, setTaskContactPickerOpen] = useState<Record<string, boolean>>({});

  useEffect(() => {
    let cancelled = false;

    const loadTasks = async () => {
      setLoading(true);
      setError(null);

      try {
        const response = await api.listTasks(deskId, selectedDate);
        if (!cancelled) {
          setTasks(response.tasks ?? []);
        }
      } catch (err) {
        if (!cancelled) {
          console.error("Failed to load tasks", err);
          setError(err instanceof Error ? err.message : "Failed to load tasks");
          setTasks([]);
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    };

    loadTasks();
    return () => {
      cancelled = true;
    };
  }, [deskId, selectedDate]);

  const visibleTasks = useMemo(() => {
    return [...tasks]
      .filter((task) => {
        if (!task.scheduled_for) return false;
        return task.scheduled_for.slice(0, 10) === selectedDate;
      })
      .sort((a, b) => {
        const aTime = a.scheduled_for ? new Date(a.scheduled_for).getTime() : 0;
        const bTime = b.scheduled_for ? new Date(b.scheduled_for).getTime() : 0;
        return aTime - bTime;
      });
  }, [selectedDate, tasks]);

  const toggleTaskExpanded = (taskId: string) => {
    setExpandedTaskIds((prev) =>
      prev.includes(taskId) ? prev.filter((id) => id !== taskId) : [...prev, taskId]
    );
  };

  const getFilteredContacts = (taskId: string) => {
    const term = (taskContactSearch[taskId] || "").trim().toLowerCase();
    if (!contacts.length) return [];

    return contacts.filter((contact) => {
      if (!term) return true;
      return (
        contact.name.toLowerCase().includes(term) ||
        contact.desk_id_ref.toLowerCase().includes(term)
      );
    });
  };

  const updateTaskStatus = async (taskId: string, status: TaskStatus) => {
    const existing = tasks.find((task) => task.id === taskId);
    if (!existing) return;

    setTasks((prev) =>
      prev.map((task) =>
        task.id === taskId
          ? { ...task, status, updated_at: new Date().toISOString() }
          : task
      )
    );

    try {
      const updated = await api.updateTaskStatus(taskId, status);
      setTasks((prev) =>
        prev.map((task) => (task.id === taskId ? { ...task, ...updated } : task))
      );
    } catch (err) {
      console.error("Failed to update task status", err);
      setTasks((prev) =>
        prev.map((task) =>
          task.id === taskId ? { ...task, status: existing.status, updated_at: existing.updated_at } : task
        )
      );
      setError(err instanceof Error ? err.message : "Failed to update task");
    }
  };

  const sendTask = async (taskId: string, targetDeskId?: string) => {
    const trimmedDeskId = (targetDeskId || taskSendTargets[taskId] || "").trim();

    if (!trimmedDeskId) {
      setError("Choose a contact or enter a desk ID before sending this task.");
      return;
    }

    if (trimmedDeskId === deskId) {
      setError("Choose a different desk before sending this task.");
      return;
    }

    try {
      const updated = await api.assignTask(taskId, trimmedDeskId);
      setTasks((prev) =>
        prev.map((task) =>
          task.id === taskId
            ? {
                ...task,
                ...updated,
                assigned_to_desk_id: trimmedDeskId,
                status: "proposed",
                updated_at: new Date().toISOString(),
              }
            : task
        )
      );
      setTaskSendTargets((prev) => ({ ...prev, [taskId]: "" }));
      setTaskContactSearch((prev) => ({ ...prev, [taskId]: "" }));
      setTaskContactPickerOpen((prev) => ({ ...prev, [taskId]: false }));
      setError(null);
    } catch (err) {
      console.error("Failed to send task", err);
      setError(err instanceof Error ? err.message : "Failed to send task");
    }
  };

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!draft.title.trim()) return;

    const scheduledFor = draft.scheduled_for
      ? toApiDateTime(draft.scheduled_for)
      : undefined;

    try {
      const created = await api.createTask(deskId, {
        title: draft.title.trim(),
        description: draft.description.trim() || undefined,
        location: draft.location.trim() || undefined,
        contact_name: draft.contact_name.trim() || undefined,
        contact_phone: draft.contact_phone.trim() || undefined,
        scheduled_for: scheduledFor,
        assigned_to_desk_id: deskId,
        created_by_desk_id: deskId,
      });

      setTasks((prev) => [created, ...prev]);
      if (draft.scheduled_for) {
        setSelectedDate(draft.scheduled_for.slice(0, 10));
      }
      setDraft(initialDraft);
      setIsQuickAddOpen(false);
      setError(null);
    } catch (err) {
      console.error("Failed to create task", err);
      setError(err instanceof Error ? err.message : "Failed to create task");
    }
  };

  return (
    <div className="battle-plan-view">
      <div className="battle-plan-header">
        <div>
          <p className="eyebrow">Operations</p>
          <h2>Battle Plan</h2>
        </div>
        <div className="battle-plan-date-controls">
          <button type="button" onClick={() => setSelectedDate(isoDate(today))}>
            Today
          </button>
          <button type="button" onClick={() => setSelectedDate(isoDate(tomorrow))}>
            Tomorrow
          </button>
          <input
            type="date"
            value={selectedDate}
            onChange={(event) => setSelectedDate(event.target.value)}
          />
        </div>
      </div>

      {error && <div className="battle-plan-error">{error}</div>}

      <div className="battle-plan-panel battle-plan-shell">
        <div className="battle-plan-toolbar">
          <h3>{new Date(`${selectedDate}T00:00:00`).toLocaleDateString(undefined, { weekday: "long", month: "short", day: "numeric" })}</h3>
          <button type="button" className="quick-add-button" onClick={() => setIsQuickAddOpen((prev) => !prev)}>
            +
          </button>
        </div>

        {isQuickAddOpen && (
          <form onSubmit={handleSubmit} className="battle-plan-quick-add">
            <input
              type="text"
              value={draft.title}
              onChange={(event) => setDraft((prev) => ({ ...prev, title: event.target.value }))}
              placeholder="Add a task..."
              autoFocus
            />
            <div className="quick-add-row">
              <input
                type="date"
                value={draft.scheduled_for}
                onChange={(event) => setDraft((prev) => ({ ...prev, scheduled_for: event.target.value }))}
              />
              <textarea
                value={draft.description}
                onChange={(event) => setDraft((prev) => ({ ...prev, description: event.target.value }))}
                placeholder="Notes, location, etc."
              />
            </div>
            <div className="quick-add-actions">
              <button type="submit" className="primary-submit">Save</button>
              <button type="button" className="secondary" onClick={() => setIsQuickAddOpen(false)}>Cancel</button>
            </div>
          </form>
        )}

        {loading && <div className="battle-plan-empty"><p>Loading tasks...</p></div>}

        {!loading && visibleTasks.length === 0 ? (
          <div className="battle-plan-empty">
            <p>No tasks scheduled for this day.</p>
          </div>
        ) : (
          !loading && (
            <div className="battle-plan-list">
              {visibleTasks.map((task, index) => {
                const personalTask = isPersonalTask(task, deskId);
                const expanded = expandedTaskIds.includes(task.id);

                return (
                  <article key={task.id} className="battle-plan-item">
                    <div className="battle-plan-item-summary">
                      <div className="task-row-number">{index + 1}</div>

                      <div className="battle-plan-item-main">
                        <div className="battle-plan-item-topline">
                          <span className="task-title">{task.title}</span>
                          <span className={`task-status status-${personalTask ? "personal" : task.status}`}>
                            {getTaskStatusLabel(task, deskId)}
                          </span>
                        </div>

                        <div className="task-subline">
                          <span>{task.scheduled_for ? new Date(task.scheduled_for).toLocaleDateString(undefined, { month: "short", day: "numeric" }) : "No date"}</span>
                        </div>
                      </div>

                      <button
                        type="button"
                        className="task-expand-toggle"
                        onClick={() => toggleTaskExpanded(task.id)}
                        aria-expanded={expanded}
                        aria-label={expanded ? "Collapse task details" : "Expand task details"}
                      >
                        {expanded ? "▾" : "›"}
                      </button>
                    </div>

                    {expanded && (
                      <div className="battle-plan-expanded">
                        {task.description && <p>{task.description}</p>}

                        <dl className="task-meta">
                          {task.location && (
                            <div>
                              <dt>Location</dt>
                              <dd>{task.location}</dd>
                            </div>
                          )}
                          {task.contact_name && (
                            <div>
                              <dt>Contact</dt>
                              <dd>
                                {task.contact_name}
                                {task.contact_phone ? ` · ${task.contact_phone}` : ""}
                              </dd>
                            </div>
                          )}
                        </dl>

                        <div className="battle-plan-actions">
                          {personalTask ? (
                            <div className="task-send-panel">
                              <input
                                type="text"
                                value={taskSendTargets[task.id] || taskContactSearch[task.id] || ""}
                                onChange={(event) => {
                                  const value = event.target.value;
                                  setTaskSendTargets((prev) => ({ ...prev, [task.id]: value }));
                                  setTaskContactSearch((prev) => ({ ...prev, [task.id]: value }));
                                }}
                                placeholder="Select contact or enter desk ID"
                              />
                              <button
                                type="button"
                                className="secondary"
                                onClick={() =>
                                  setTaskContactPickerOpen((prev) => ({
                                    ...prev,
                                    [task.id]: !prev[task.id],
                                  }))
                                }
                              >
                                Contacts
                              </button>
                              <button type="button" onClick={() => void sendTask(task.id, taskSendTargets[task.id])}>
                                Send task
                              </button>
                              {taskContactPickerOpen[task.id] && (
                                <div className="task-contact-picker">
                                  {getFilteredContacts(task.id).length === 0 ? (
                                    <span className="task-contact-empty">No contacts found</span>
                                  ) : (
                                    getFilteredContacts(task.id).slice(0, 6).map((contact) => (
                                      <button
                                        key={contact.id}
                                        type="button"
                                        className="task-contact-option"
                                        onClick={() => {
                                          setTaskSendTargets((prev) => ({
                                            ...prev,
                                            [task.id]: contact.desk_id_ref,
                                          }));
                                          setTaskContactSearch((prev) => ({
                                            ...prev,
                                            [task.id]: contact.name,
                                          }));
                                          setTaskContactPickerOpen((prev) => ({
                                            ...prev,
                                            [task.id]: false,
                                          }));
                                        }}
                                      >
                                        {contact.name} · {contact.desk_id_ref}
                                      </button>
                                    ))
                                  )}
                                </div>
                              )}
                            </div>
                          ) : task.assigned_to_desk_id === deskId && task.created_by_desk_id !== deskId ? (
                            <>
                              <button type="button" onClick={() => void updateTaskStatus(task.id, "accepted")}>
                                Accept
                              </button>
                              <button
                                type="button"
                                className="secondary"
                                onClick={() => void updateTaskStatus(task.id, "rejected")}
                              >
                                Reject
                              </button>
                            </>
                          ) : null}
                        </div>
                      </div>
                    )}
                  </article>
                );
              })}
            </div>
          )
        )}
      </div>
    </div>
  );
}
