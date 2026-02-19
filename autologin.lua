-- QUIK AutoLogin (creds REQUIRED, no secrets in code, robust UI heuristics, debug-friendly logs, low disk noise)
-- Требует: w32.dll в <workingFolder>\w32\<LUADIR>\w32.dll (стандартно для QUIK + QLua + w32)

-----------------------------
-- CONFIG
-----------------------------
local CFG = {
  -- Креды НЕ храним в коде. Обязательны всегда.
  -- Источники (по приоритету): ENV -> INI файл.
  CREDS = {
    ENV_LOGIN = "QUIK_LOGIN",
    ENV_PASS  = "QUIK_PASS",
    -- Если nil => <workingFolder>\quik_creds.ini
    FILE = nil,
  },

  LOOP_SLEEP_MS = 750,

  CONNECT = {
    -- WM_COMMAND id для "Установить соединение..." (100 часто подходит; при необходимости добавьте альтернативы)
    CMD_IDS = { 100 },
    COOLDOWN_SEC = 15,
  },

  LOGIN_FLOW = {
    TRIES = 30,
    TRY_SLEEP_MS = 250,
    -- После первой попытки перебираем серверы в ComboBox (если он есть)
    TRY_SERVER_ITERATION = true,
  },

  WORKTIME = {
    -- По умолчанию выключено, чтобы не тащить "вечные" календари.
    ENABLED = false,

    TZ_OFFSET_SEC = 10800,      -- GMT+3 Москва
    START_MINUTE  = 590,        -- 09:50
    END_MINUTE    = 23*60 + 59, -- почти весь день

    -- Файл выходных: по строке YYYYMMDD (нерабочий), комментарии '#'
    HOLIDAYS_FILE = nil,
    -- Переопределения: [YYYYMMDD]=false/true
    HOLIDAYS = {},
  },

  W32 = {
    -- Если нужно зафиксировать точную папку dll:
    -- LUADIR = "x64-Lua53"
    LUADIR = nil,
  },

  LOG = {
    ENABLED = true,
    PATH = nil,               -- default: <workingFolder>\quik_autologin.log
    LEVEL = "INFO",           -- ERROR|WARN|INFO|DEBUG|TRACE

    MAX_BYTES = 512 * 1024,
    KEEP_ROTATIONS = 3,

    RING_SIZE = 250,
    FLUSH_RING_ON_ERROR = true,

    DUMP_CONTROLS_ON_ERROR = true,
    DUMP_CLASSES = { "Static", "ComboBox", "Edit", "Button" },
    DUMP_MAX_PER_CLASS = 64,
  },
}

-----------------------------
-- INTERNALS
-----------------------------
local w32
local PID
local MAIN_HWND = 0
local is_run = true

local STATE = {
  last_connected = nil,
  server_count = nil,
  server_idx = -1,             -- -1 => не менять выбор (первая попытка на "последнем сервере")
  last_connect_ts = 0,

  creds = nil,                 -- {login=..., pass=...} cached in memory (НЕ логируем)
  fatal = false,               -- если креды не найдены или w32 не загрузился и т.п.
  creds_missing_warned = false,

  holidays_cache = nil,
  dumped_signatures = {},
}

local LEVELS = { ERROR=1, WARN=2, INFO=3, DEBUG=4, TRACE=5 }

-- fallback constants
local WM_COMMAND   = 0x0111
local BM_CLICK     = 0x00F5
local CB_GETCOUNT  = 0x0146
local CB_SETCURSEL = 0x014E

local function now_ts() return os.time() end
local function now_str()
  local ok, s = pcall(os.date, "%Y-%m-%d %H:%M:%S")
  return (ok and s) or tostring(now_ts())
end

local function hex(h)
  h = tonumber(h) or 0
  if h <= 0 then return "0" end
  return string.format("0x%X", h)
end

local function trim(s)
  return (tostring(s):gsub("^%s+",""):gsub("%s+$",""))
end

-----------------------------
-- LOG (ring buffer + rotation)
-----------------------------
local RING = { buf = {}, cap = CFG.LOG.RING_SIZE or 250, idx = 1, count = 0 }

local function ring_add(line)
  local cap = RING.cap
  if cap <= 0 then return end
  RING.buf[RING.idx] = line
  RING.idx = (RING.idx % cap) + 1
  if RING.count < cap then RING.count = RING.count + 1 end
end

local function file_size(path)
  local f = io.open(path, "rb"); if not f then return 0 end
  local ok, sz = pcall(function() f:seek("end"); return f:seek() end)
  f:close()
  return (ok and sz) or 0
end

local function rotate_logs()
  local path = CFG.LOG.PATH
  if not path then return end
  if file_size(path) < (CFG.LOG.MAX_BYTES or 0) then return end

  local keep = CFG.LOG.KEEP_ROTATIONS or 0
  if keep < 1 then os.remove(path); return end

  for i = keep, 2, -1 do
    os.remove(path .. "." .. i)
    os.rename(path .. "." .. (i-1), path .. "." .. i)
  end
  os.remove(path .. ".1")
  os.rename(path, path .. ".1")
end

local function disk_level_ok(level)
  local want = LEVELS[CFG.LOG.LEVEL] or LEVELS.INFO
  return (LEVELS[level] or 999) <= want
end

local function write_line(line)
  if not CFG.LOG.PATH then
    message(line)
    return
  end
  rotate_logs()
  local f = io.open(CFG.LOG.PATH, "a")
  if not f then
    message("LOG open failed: " .. tostring(CFG.LOG.PATH))
    message(line)
    return
  end
  f:write(line)
  f:close()
end

local function flush_ring()
  if not (CFG.LOG.FLUSH_RING_ON_ERROR and CFG.LOG.PATH) then return end
  if RING.count <= 0 then return end

  local cap = RING.cap
  local start = RING.idx - RING.count
  while start <= 0 do start = start + cap end

  write_line(string.format("[%s] DEBUG  ---- ring dump (%d lines) ----\n", now_str(), RING.count))
  for i = 0, RING.count-1 do
    local pos = ((start + i - 1) % cap) + 1
    write_line(RING.buf[pos] or "")
  end
  write_line(string.format("[%s] DEBUG  ---- ring dump end ----\n", now_str()))
end

local function logf(level, fmt, ...)
  if not CFG.LOG.ENABLED then return end
  local msg = fmt
  if select("#", ...) > 0 then
    local ok, s = pcall(string.format, fmt, ...)
    msg = ok and s or (fmt .. " [format error]")
  end
  local line = string.format("[%s] %-5s %s\n", now_str(), level, msg)

  ring_add(line)
  if level == "ERROR" then flush_ring() end

  if disk_level_ok(level) then
    write_line(line)
  end
end

-----------------------------
-- SAFE w32 calls
-----------------------------
local function w32call(fname, ...)
  if not w32 or not w32[fname] then
    logf("ERROR", "w32.%s is nil", tostring(fname))
    return nil
  end
  local ok, a, b, c, d, e, f = pcall(w32[fname], ...)
  if not ok then
    logf("ERROR", "w32.%s failed: %s", tostring(fname), tostring(a))
    return nil
  end
  return a, b, c, d, e, f
end

local function wtxt(h) return (w32call("GetWindowText", h) or "") end

local function wrect(h)
  local l,t,r,b = w32call("GetWindowRect", h)
  if not l then return 0,0,0,0 end
  return l,t,r,b
end

local function top_y(h)
  local _,t = wrect(h)
  return t
end

local function width(h)
  local l,_,r,_ = wrect(h)
  return (r - l)
end

local function dlg_ctrl_id(h)
  if w32 and w32.GetDlgCtrlID then
    return w32call("GetDlgCtrlID", h)
  end
  return nil
end

-----------------------------
-- CREDS (env or ini; REQUIRED; never logged)
-----------------------------
local function read_creds_file(path)
  local f = io.open(path, "r")
  if not f then return nil end

  local login, pass
  for line in f:lines() do
    line = trim(line)
    if line ~= "" and not line:match("^#") then
      local k,v = line:match("^([%w_]+)%s*=%s*(.+)$")
      if k and v then
        k = k:lower()
        if k == "login" then login = trim(v) end
        if k == "pass"  then pass  = trim(v) end
      end
    end
  end
  f:close()

  if login and pass and login ~= "" and pass ~= "" then
    return login, pass
  end
  return nil
end

local function require_creds()
  if STATE.creds then
    return STATE.creds.login, STATE.creds.pass
  end

  -- env first
  local l = os.getenv(CFG.CREDS.ENV_LOGIN or "")
  local p = os.getenv(CFG.CREDS.ENV_PASS  or "")
  if l and p and l ~= "" and p ~= "" then
    STATE.creds = { login = l, pass = p }
    logf("INFO", "Creds source: env (%s/%s)", tostring(CFG.CREDS.ENV_LOGIN), tostring(CFG.CREDS.ENV_PASS))
    return l, p
  end

  -- file next
  local path = CFG.CREDS.FILE
  if not path or path == "" then
    path = getWorkingFolder() .. "\\quik_creds.ini"
  end
  local fl, fp = read_creds_file(path)
  if fl and fp then
    STATE.creds = { login = fl, pass = fp }
    logf("INFO", "Creds source: file (%s)", tostring(path))
    return fl, fp
  end

  if not STATE.creds_missing_warned then
    STATE.creds_missing_warned = true
    logf("ERROR", "Creds REQUIRED but not found. Set env %s/%s or create %s.",
      tostring(CFG.CREDS.ENV_LOGIN), tostring(CFG.CREDS.ENV_PASS), tostring(path))
    message("AutoLogin: creds REQUIRED but not found. Set env QUIK_LOGIN/QUIK_PASS or create quik_creds.ini (see log).")
  end
  return nil
end

-----------------------------
-- Window search helpers
-----------------------------
local function collect_children_by_class(hParent, className, limit)
  local res = {}
  local h = 0
  while true do
    h = w32call("FindWindowEx", hParent, h, className, "")
    if not h or h == 0 then break end
    res[#res+1] = h
    if limit and #res >= limit then break end
  end
  return res
end

local function dump_controls(hParent, tag)
  tag = tag or "dlg"
  for _, cls in ipairs(CFG.LOG.DUMP_CLASSES) do
    local arr = collect_children_by_class(hParent, cls, CFG.LOG.DUMP_MAX_PER_CLASS)
    logf("DEBUG", "%s: class=%s count=%d parent=%s title='%s'", tag, cls, #arr, hex(hParent), wtxt(hParent))
    for i = 1, #arr do
      local h = arr[i]
      local txt = wtxt(h)

      -- SECURITY: Edit может содержать пароль — в лог не пишем содержимое
      if cls == "Edit" then
        txt = "<hidden,len=" .. tostring(#(txt or "")) .. ">"
      end

      local l,t,r,b = wrect(h)
      local id = dlg_ctrl_id(h)
      logf("DEBUG", "  [%02d] hwnd=%s class=%s id=%s rect=[%d,%d,%d,%d] w=%d y=%d txt='%s'",
        i, hex(h), cls, tostring(id), l,t,r,b, (r-l), t, txt)
    end
  end
end

local function ensure_dump(hDlg, reason)
  if not CFG.LOG.DUMP_CONTROLS_ON_ERROR then return end
  local sig = (wtxt(hDlg) or "") .. "|" ..
              tostring(#collect_children_by_class(hDlg, "Edit", 32)) .. "|" ..
              tostring(#collect_children_by_class(hDlg, "Button", 32))
  if not STATE.dumped_signatures[sig] or reason == "error" then
    STATE.dumped_signatures[sig] = true
    logf("DEBUG", "Dumping dialog controls (reason=%s) hwnd=%s title='%s'", tostring(reason), hex(hDlg), wtxt(hDlg))
    dump_controls(hDlg, "login_dlg")
  end
end

local function get_main_window()
  local h = 0
  while true do
    h = w32call("FindWindowEx", 0, h, "InfoClass", "")
    if not h or h == 0 then return 0 end
    local _, p = w32call("GetWindowThreadProcessId", h)
    if p == PID then return h end
  end
end

local function iter_top_level_dialogs(fn)
  local h = 0
  while true do
    h = w32call("FindWindowEx", 0, h, "#32770", "")
    if not h or h == 0 then break end
    local _, p = w32call("GetWindowThreadProcessId", h)
    if p == PID then
      if fn(h) == false then return end
    end
  end
end

local function has_ok_button_id1(hDlg)
  local btns = collect_children_by_class(hDlg, "Button", 32)
  for _, b in ipairs(btns) do
    local id = dlg_ctrl_id(b)
    if tonumber(id) == 1 then
      return true, b
    end
  end
  return false, 0
end

local function looks_like_login_dialog(hDlg)
  -- Эвристика: #32770 в процессе QUIK, >=2 Edit, и кнопка OK (DlgCtrlID=1) (или хотя бы какая-то Button)
  local edits = collect_children_by_class(hDlg, "Edit", 16)
  if #edits < 2 then return false end
  local ok = has_ok_button_id1(hDlg)
  if ok then return true end
  local btns = collect_children_by_class(hDlg, "Button", 8)
  return (#btns >= 1)
end

local function get_login_dialog()
  local found = 0
  iter_top_level_dialogs(function(h)
    if looks_like_login_dialog(h) then
      found = h
      return false
    end
    return true
  end)
  return found
end

-----------------------------
-- Control picking (robust heuristics)
-----------------------------
local function pick_login_pass_controls(hDlg)
  -- A) Classic: ComboBox(server) -> Edit(login) -> Edit(pass)
  local hServer = w32call("FindWindowEx", hDlg, 0, "ComboBox", "")
  if hServer and hServer ~= 0 then
    local hLogin = w32call("FindWindowEx", hDlg, hServer, "Edit", "")
    local hPass  = (hLogin and hLogin ~= 0) and w32call("FindWindowEx", hDlg, hLogin, "Edit", "") or 0
    if hLogin and hLogin ~= 0 and hPass and hPass ~= 0 then
      return hServer, hLogin, hPass, "combobox_then_two_edits"
    end
  end

  -- B) Fallback: 2 самых широких Edit, порядок по Y (верхний=логин)
  local edits = collect_children_by_class(hDlg, "Edit", 32)
  if #edits < 2 then return 0,0,0,"no_edits" end

  table.sort(edits, function(a, b)
    local wa, wb = width(a), width(b)
    if wa ~= wb then return wa > wb end
    return top_y(a) < top_y(b)
  end)

  local e1, e2 = edits[1], edits[2]
  if top_y(e1) <= top_y(e2) then
    return 0, e1, e2, "two_widest_by_y"
  else
    return 0, e2, e1, "two_widest_by_y_swapped"
  end
end

local function maybe_iterate_server(hServer)
  if not (CFG.LOGIN_FLOW.TRY_SERVER_ITERATION and hServer and hServer ~= 0) then return end

  if STATE.server_count == nil then
    local msg = (w32 and w32.CB_GETCOUNT) or CB_GETCOUNT
    STATE.server_count = tonumber(w32call("SendMessage", hServer, msg, 0, 0)) or 0
    logf("DEBUG", "Server combobox count=%d", STATE.server_count)
  end

  local cnt = STATE.server_count or 0
  if cnt <= 0 then return end

  if STATE.server_idx >= 0 then
    local msg = (w32 and w32.CB_SETCURSEL) or CB_SETCURSEL
    local idx = STATE.server_idx % cnt
    w32call("SendMessage", hServer, msg, idx, 0)
    logf("INFO", "Server selected idx=%d/%d", idx, cnt)
  end

  STATE.server_idx = STATE.server_idx + 1
end

local function click_ok_or_login(hDlg)
  local ok, hBtn = has_ok_button_id1(hDlg)
  if ok and hBtn ~= 0 then
    w32call("SendMessage", hBtn, BM_CLICK, 0, 0)
    logf("INFO", "Clicked OK(ID=1) button: hwnd=%s", hex(hBtn))
    return true
  end

  local cmd = (w32 and w32.WM_COMMAND) or WM_COMMAND
  w32call("PostMessage", hDlg, cmd, 1, 0)
  logf("WARN", "OK(ID=1) button not found; fallback WM_COMMAND IDOK=1 used")
  return false
end

-----------------------------
-- WorkTime (optional)
-----------------------------
local function load_holidays_file(path)
  local f = io.open(path, "r")
  if not f then return nil end
  local set = {}
  for line in f:lines() do
    line = trim(line)
    if line ~= "" and not line:match("^#") then
      local n = tonumber(line)
      if n then set[n] = false end
    end
  end
  f:close()
  return set
end

local function get_holidays_set()
  if STATE.holidays_cache ~= nil then return STATE.holidays_cache end

  local set = {}
  if CFG.WORKTIME.HOLIDAYS_FILE then
    local fset = load_holidays_file(CFG.WORKTIME.HOLIDAYS_FILE)
    if fset then
      STATE.holidays_cache = fset
      logf("INFO", "Holidays loaded from file: %s", tostring(CFG.WORKTIME.HOLIDAYS_FILE))
      return STATE.holidays_cache
    end
    logf("WARN", "Holidays file configured but not readable: %s", tostring(CFG.WORKTIME.HOLIDAYS_FILE))
  end

  for k,v in pairs(CFG.WORKTIME.HOLIDAYS or {}) do
    set[tonumber(k)] = v
  end

  STATE.holidays_cache = set
  return STATE.holidays_cache
end

local function in_worktime()
  if not CFG.WORKTIME.ENABLED then return true end

  local dt = os.date("!*t", os.time() + (CFG.WORKTIME.TZ_OFFSET_SEC or 0))
  local ymd = dt.year*10000 + dt.month*100 + dt.day

  local holidays = get_holidays_set()
  local day_flag = holidays[ymd] -- false/true/nil

  if day_flag == false then return false end
  if day_flag == nil then
    if dt.wday == 1 or dt.wday == 7 then return false end
  end

  local minutes = dt.hour*60 + dt.min
  if minutes < (CFG.WORKTIME.START_MINUTE or 0) then return false end
  if minutes > (CFG.WORKTIME.END_MINUTE or 24*60) then return false end

  return true
end

-----------------------------
-- Connect + Login flow
-----------------------------
local function quik_connect()
  local ts = now_ts()
  if ts - (STATE.last_connect_ts or 0) < (CFG.CONNECT.COOLDOWN_SEC or 0) then
    return
  end
  STATE.last_connect_ts = ts

  local cmd = (w32 and w32.WM_COMMAND) or WM_COMMAND
  for _, id in ipairs(CFG.CONNECT.CMD_IDS or {}) do
    w32call("PostMessage", MAIN_HWND, cmd, id, 0)
    logf("INFO", "Connect WM_COMMAND sent: cmd=%d main=%s", tonumber(id) or -1, hex(MAIN_HWND))
  end
end

local function try_login_once(i)
  local login, pass = require_creds()
  if not (login and pass) then
    -- креды обязательны: не кликаем ОК, чтобы не отправить пустое
    return false
  end

  local hDlg = get_login_dialog()
  if hDlg == 0 then
    logf("TRACE", "try_login_once[%d]: login dialog not found", i)
    return false
  end

  local hServer, hLogin, hPass, strategy = pick_login_pass_controls(hDlg)
  if hLogin == 0 or hPass == 0 then
    logf("ERROR", "Login controls not found (strategy=%s) dlg=%s title='%s'",
      tostring(strategy), hex(hDlg), wtxt(hDlg))
    ensure_dump(hDlg, "error")
    return false
  end

  maybe_iterate_server(hServer)

  w32call("SetWindowText", hLogin, login)
  w32call("SetWindowText", hPass,  pass)

  logf("INFO", "Filled fields (strategy=%s) dlg=%s", tostring(strategy), hex(hDlg))
  click_ok_or_login(hDlg)
  return true
end

-----------------------------
-- w32 loader
-----------------------------
local function load_w32()
  local wf = getWorkingFolder()
  local candidates = {}

  if CFG.W32.LUADIR and CFG.W32.LUADIR ~= "" then
    candidates[#candidates+1] = CFG.W32.LUADIR
  else
    local v = _VERSION or ""
    if v:find("5.1") then candidates[#candidates+1] = "x64-Lua51" end
    if v:find("5.3") then candidates[#candidates+1] = "x64-Lua53" end
    if v:find("5.4") then candidates[#candidates+1] = "x64-Lua54" end
    candidates[#candidates+1] = "x32"
    candidates[#candidates+1] = "x64"
    candidates[#candidates+1] = "x64-Lua51"
    candidates[#candidates+1] = "x64-Lua53"
    candidates[#candidates+1] = "x64-Lua54"
  end

  for _, dir in ipairs(candidates) do
    package.cpath = package.cpath .. ";" .. wf .. "\\w32\\" .. dir .. "\\?.dll"
    package.loaded["w32"] = nil
    local ok, mod = pcall(require, "w32")
    if ok and mod then
      w32 = mod
      logf("INFO", "w32 loaded (LUADIR=%s)", tostring(dir))
      return true
    end
  end
  return false
end

-----------------------------
-- QLUA entry points
-----------------------------
function OnInit()
  local wf = getWorkingFolder()
  CFG.LOG.PATH = CFG.LOG.PATH or (wf .. "\\quik_autologin.log")

  logf("INFO", "==== AutoLogin start ====")
  logf("INFO", "WorkingFolder=%s", wf)
  logf("INFO", "LogPath=%s", CFG.LOG.PATH)

  -- Креды обязаны быть ДО запуска
  local l, p = require_creds()
  if not (l and p) then
    STATE.fatal = true
    logf("ERROR", "Fatal: creds missing. Script will not run.")
    return
  end

  if not load_w32() then
    STATE.fatal = true
    logf("ERROR", "require('w32') failed. Check LUADIR and DLL path.")
    message("AutoLogin: w32 not loaded. Check LUADIR and w32.dll. See log: " .. CFG.LOG.PATH)
    return
  end

  PID = w32call("GetCurrentProcessId")
  logf("INFO", "PID=%s", tostring(PID))

  MAIN_HWND = get_main_window()
  logf("INFO", "MAIN_HWND=%s", hex(MAIN_HWND))
  if MAIN_HWND == 0 then
    STATE.fatal = true
    logf("ERROR", "Main window InfoClass not found.")
    message("AutoLogin: main window not found (InfoClass). See log: " .. CFG.LOG.PATH)
  end
end

function main()
  if STATE.fatal then
    logf("ERROR", "main(): fatal flag set; exiting")
    return
  end

  is_run = true
  while is_run do
    local conn = isConnected()

    if STATE.last_connected ~= conn then
      logf("INFO", "isConnected() changed: %d", conn)
      STATE.last_connected = conn
      if conn ~= 0 then
        STATE.server_count = nil
        STATE.server_idx = -1
      end
    end

    if conn == 0 then
      if in_worktime() then
        quik_connect()
        for i = 1, (CFG.LOGIN_FLOW.TRIES or 30) do
          if not is_run then break end
          if isConnected() ~= 0 then
            logf("INFO", "Connected during login tries at i=%d", i)
            break
          end
          try_login_once(i)
          sleep(CFG.LOGIN_FLOW.TRY_SLEEP_MS or 250)
        end
      else
        logf("TRACE", "Out of worktime; skipping connect/login")
      end
    end

    collectgarbage("step")
    sleep(CFG.LOOP_SLEEP_MS or 750)
  end
end

function OnStop()
  is_run = false
  logf("INFO", "==== AutoLogin stop ====")
  return 100
end
