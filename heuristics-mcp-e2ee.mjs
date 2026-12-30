#!/usr/bin/env node
/**
 * HEURISTICS GANTT — ZERO-KNOWLEDGE E2EE LOCAL MCP BRIDGE (v2.3.0)
 * Zero external npm dependencies required (uses native Node.js 20+ crypto & fetch).
 *
 * Encrypts every MCP tool call (toolName + arguments) locally on your machine with AES-256-GCM
 * using HEURISTICS_E2EE_KEY BEFORE sending ciphertext through https://gantt.heuristics.ru/api/bridge/e2ee-call.
 * Even in the server's volatile RAM, 0 bytes of plaintext task names or commands ever exist!
 */

import crypto from 'node:crypto';
import readline from 'node:readline';

const ENDPOINT = (process.env.HEURISTICS_GANTT_URL || 'https://gantt.heuristics.ru').replace(/\/+$/, '');
const MCP_KEY = process.env.HEURISTICS_MCP_KEY || '';
const E2EE_KEY = process.env.HEURISTICS_E2EE_KEY || '';

const INSTRUCTIONS = `Вы подключены к живой доске Heuristics · Gantt (https://gantt.heuristics.ru) через сквозной E2EE-мост напрямую в браузер пользователя.
ПРАВИЛА ДОСКИ:
1. Сначала вызовите list_projects, затем get_project_snapshot(project_id).
2. Иерархия: Этапы создавайте с type: "summary" (или через массив children в generate_project_plan), задачи внутри этапа — с type: "task" и parent_id этапа (заполняйте details — ожидаемый результат), вехи/дедлайны — type: "milestone" (duration_days: 0). На сам этап исполнителей не ставьте.
3. Участники и работа вдвоём: одного или нескольких исполнителей передавайте в массиве assignees: ["Анна", "Дмитрий"] (или через запятую в assignee_tag: "Анна, Дмитрий"). Общий список команды можно передать в roles.
4. Статусы (progress): 0 = В плане, 50 (1..99) = В работе, 100 = Готово. График по умолчанию 5/2 (workdays_5_2), связи Финиш-Старт (link_type: "e2s"). Для сдвига зависимых сроков используйте shift_schedule_cascade.
5. Для контроля команды и готовых сообщений в чат вызывайте generate_team_checkins и analyze_project_health. Для отката ошибки — undo_last_action. Удаление >4 задач требует согласия пользователя и confirm_large_delete: true.`;

function b64UrlToBuf(str) {
  const pad = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  return Buffer.from(pad, 'base64');
}

function bufToB64Url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function encryptAesGcm(obj, keyB64Url) {
  const key = b64UrlToBuf(keyB64Url);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plain = Buffer.from(JSON.stringify(obj), 'utf8');
  const enc = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
  return { alg: 'AES-256-GCM', z: 0, iv: bufToB64Url(iv), ct: bufToB64Url(enc) };
}

function decryptAesGcm(envelope, keyB64Url) {
  const key = b64UrlToBuf(keyB64Url);
  const iv = b64UrlToBuf(envelope.iv);
  const raw = b64UrlToBuf(envelope.ct);
  const tag = raw.subarray(raw.length - 16);
  const body = raw.subarray(0, raw.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const dec = Buffer.concat([decipher.update(body), decipher.final()]);
  return JSON.parse(dec.toString('utf8'));
}

const TOOLS = [
  {
    name: 'list_projects',
    description: 'List all Gantt projects in the user’s open browser / USB vault via E2EE tunnel.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'generate_project_plan',
    description: 'Create a complete Gantt project with summary stages (children), tasks, deliverables, co-assignees, and 5/2 dates.',
    inputSchema: {
      type: 'object',
      required: ['title', 'tasks_tree'],
      properties: {
        title: { type: 'string' },
        description: { type: 'string' },
        start_date: { type: 'string' },
        calendar_mode: { type: 'string', enum: ['workdays_5_2', 'calendar_7_0'] },
        roles: { type: 'array', items: { type: 'string' } },
        capture_baseline: { type: 'boolean' },
        tasks_tree: { type: 'array', items: { type: 'object' } },
      },
    },
  },
  {
    name: 'get_project_snapshot',
    description: 'Read full project snapshot: stages, tasks, co-assignees, progress %, links, deadline chain, and human checkpoints.',
    inputSchema: {
      type: 'object',
      required: ['project_id'],
      properties: {
        project_id: { type: 'string' },
        include_critical_path: { type: 'boolean' },
      },
    },
  },
  {
    name: 'upsert_tasks_batch',
    description: 'Batch add/update/delete stages (type:"summary"), tasks (type:"task", parent_id), milestones (type:"milestone"), statuses (progress: 0|50|100), co-assignees (assignees: ["Анна","Дмитрий"]), roles, and links.',
    inputSchema: {
      type: 'object',
      required: ['project_id'],
      properties: {
        project_id: { type: 'string' },
        title: { type: 'string' },
        roles: { type: 'array', items: { type: 'string' } },
        confirm_large_delete: { type: 'boolean' },
        upsert_tasks: { type: 'array', items: { type: 'object' } },
        delete_task_ids: { type: 'array', items: { type: 'string' } },
        add_links: { type: 'array', items: { type: 'object' } },
        delete_link_ids: { type: 'array', items: { type: 'string' } },
        summary_note: { type: 'string' },
      },
    },
  },
  {
    name: 'undo_last_action',
    description: 'Revert the most recent AI or board mutation using local browser snapshot history.',
    inputSchema: {
      type: 'object',
      required: ['project_id'],
      properties: {
        project_id: { type: 'string' },
        snapshot_id: { type: 'string' },
      },
    },
  },
  {
    name: 'shift_schedule_cascade',
    description: 'Cascade date shifts across dependent tasks & milestones respecting 5/2 workdays.',
    inputSchema: {
      type: 'object',
      required: ['project_id', 'anchor_task_id'],
      properties: {
        project_id: { type: 'string' },
        anchor_task_id: { type: 'string' },
        delay_days: { type: 'number' },
        new_start_date: { type: 'string' },
      },
    },
  },
  {
    name: 'analyze_project_health',
    description: 'Analyze deadline-affecting chain (CPM), overdue tasks, bottlenecks, and baseline deviations.',
    inputSchema: {
      type: 'object',
      required: ['project_id'],
      properties: { project_id: { type: 'string' }, today_date: { type: 'string' } },
    },
  },
  {
    name: 'manage_baseline',
    description: 'Capture, compare, or clear baseline snapshot ("Было → Стало").',
    inputSchema: {
      type: 'object',
      required: ['project_id', 'action'],
      properties: {
        project_id: { type: 'string' },
        action: { type: 'string', enum: ['capture', 'compare', 'clear'] },
        label: { type: 'string' },
      },
    },
  },
  {
    name: 'resolve_human_gate',
    description: 'Resolve a Human Checkpoint Gate (approve or branch_rework).',
    inputSchema: {
      type: 'object',
      required: ['project_id', 'gate_task_id', 'decision'],
      properties: {
        project_id: { type: 'string' },
        gate_task_id: { type: 'string' },
        decision: { type: 'string', enum: ['approve', 'branch_rework'] },
        note: { type: 'string' },
        rework_title: { type: 'string' },
        rework_duration_days: { type: 'number' },
        rework_assignee: { type: 'string' },
      },
    },
  },
  {
    name: 'replan_from_checkpoint',
    description: 'Replace future downstream tasks after a checkpoint with an adapted plan.',
    inputSchema: {
      type: 'object',
      required: ['project_id', 'checkpoint_task_id', 'new_future_tasks_tree'],
      properties: {
        project_id: { type: 'string' },
        checkpoint_task_id: { type: 'string' },
        new_future_tasks_tree: { type: 'array', items: { type: 'object' } },
        summary_note: { type: 'string' },
      },
    },
  },
  {
    name: 'generate_team_checkins',
    description: 'Generate ready-to-send status check-in messages per person and a group chat digest.',
    inputSchema: {
      type: 'object',
      required: ['project_id'],
      properties: { project_id: { type: 'string' }, today_date: { type: 'string' } },
    },
  },
  {
    name: 'post_team_announcement',
    description: 'Post or clear a mandatory read-acknowledgment announcement banner/modal shown to every team member on board entry.',
    inputSchema: {
      type: 'object',
      required: ['project_id'],
      properties: {
        project_id: { type: 'string' },
        action: { type: 'string', enum: ['post', 'clear'] },
        title: { type: 'string' },
        message: { type: 'string' },
        author: { type: 'string' },
        require_ack: { type: 'boolean' },
      },
    },
  },
  {
    name: 'manage_meetings',
    description: 'Schedule/update team meetings (linked to a folder_id on the Gantt timeline or whole project) and mark participant attendance.',
    inputSchema: {
      type: 'object',
      required: ['project_id'],
      properties: {
        project_id: { type: 'string' },
        action: { type: 'string', enum: ['upsert', 'mark_attendance', 'delete'] },
        meeting_id: { type: 'string' },
        title: { type: 'string' },
        date: { type: 'string', description: 'YYYY-MM-DD' },
        time: { type: 'string', description: 'HH:MM' },
        recurrence: { type: 'string', enum: ['none', 'daily', 'weekly', 'biweekly', 'monthly'] },
        folder_id: { type: ['string', 'null'] },
        link: { type: 'string' },
        note: { type: 'string' },
        attendees: { type: 'array', items: { type: 'string' } },
        absent: { type: 'array', items: { type: 'string' } },
        set_absences: { type: 'object', description: 'Map of participant name -> total absences count' },
      },
    },
  },
];

function sendRpc(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

const rl = readline.createInterface({ input: process.stdin, terminal: false });

rl.on('line', async (line) => {
  if (!line.trim()) return;
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return;
  }

  if (msg.method === 'initialize') {
    return sendRpc({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'heuristics-gantt-e2ee', version: '2.3.0' },
        instructions: INSTRUCTIONS,
      },
    });
  }

  if (msg.method === 'notifications/initialized') return;

  if (msg.method === 'tools/list') {
    return sendRpc({ jsonrpc: '2.0', id: msg.id, result: { tools: TOOLS } });
  }

  if (msg.method === 'tools/call') {
    try {
      if (!MCP_KEY || !E2EE_KEY) {
        throw new Error('Set HEURISTICS_MCP_KEY and HEURISTICS_E2EE_KEY in your MCP env configuration.');
      }
      const encryptedCall = encryptAesGcm(
        { toolName: msg.params?.name, args: msg.params?.arguments || {} },
        E2EE_KEY
      );
      const res = await fetch(`${ENDPOINT}/api/bridge/e2ee-call`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${MCP_KEY}`,
        },
        body: JSON.stringify({ envelope: encryptedCall }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      const decrypted = decryptAesGcm(body.envelope, E2EE_KEY);
      if (decrypted.error) throw new Error(decrypted.error);

      return sendRpc({
        jsonrpc: '2.0',
        id: msg.id,
        result: { content: [{ type: 'text', text: JSON.stringify(decrypted.result, null, 2) }] },
      });
    } catch (err) {
      return sendRpc({
        jsonrpc: '2.0',
        id: msg.id,
        result: { isError: true, content: [{ type: 'text', text: err.message }] },
      });
    }
  }

  if (msg.id !== undefined) {
    sendRpc({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } });
  }
});
