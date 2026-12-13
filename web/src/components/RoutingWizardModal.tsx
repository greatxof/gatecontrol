import React, { useEffect, useState } from 'react';
import {
  Wand2,
  X,
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Play,
  ArrowRight,
  ArrowLeft,
  Check,
} from 'lucide-react';
import { api } from '../api';
import {
  GatewayConfig,
  Lang,
  LintResult,
  RouteSimResult,
  SmartRoutingRule,
  StaticRoute,
} from '../types';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  initialMode: 'smart_routing' | 'static_route';
  onClose: () => void;
  onApplySmartRule: (rule: SmartRoutingRule) => void;
  onApplyStaticRoute: (route: StaticRoute) => void;
}

export const RoutingWizardModal: React.FC<Props> = ({
  lang,
  config,
  initialMode,
  onClose,
  onApplySmartRule,
  onApplyStaticRoute,
}) => {
  const ru = lang === 'ru';
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [mode, setMode] = useState<'smart_routing' | 'static_route'>(initialMode);

  // Smart Routing draft
  const [ruleName, setRuleName] = useState(ru ? 'Новое правило маршрутизации' : 'New Routing Rule');
  const [matchType, setMatchType] = useState<SmartRoutingRule['matchType']>('domain_suffix');
  const [matchValue, setMatchValue] = useState('');
  const [target, setTarget] = useState('PROXY');
  const [order, setOrder] = useState((config.vpn?.smartRouting?.rules?.length || 0) + 1);

  // Static Route draft
  const [routeName, setRouteName] = useState(ru ? 'Маршрут в подсеть' : 'Subnet Static Route');
  const [network, setNetwork] = useState('10.10.0.0/24');
  const [gateway, setGateway] = useState('');
  const [iface, setIface] = useState(
    config.vpn?.wireguard?.interfaces?.[0]?.name || config.interfaces?.[1]?.name || 'eth1'
  );
  const [metric, setMetric] = useState(10);

  // Validation & Simulation
  const [lint, setLint] = useState<LintResult | null>(null);
  const [lintLoading, setLintLoading] = useState(false);
  const [simTarget, setSimTarget] = useState('');
  const [simResult, setSimResult] = useState<RouteSimResult | null>(null);
  const [simErr, setSimErr] = useState('');

  const urlGroups = config.definitions?.urlGroups || [];
  const ipGroups = config.definitions?.ipGroups || [];
  const vlessOutbounds = config.vpn?.vlessOutbounds || [];
  const wgIfaces = config.vpn?.wireguard?.interfaces || [];

  const buildDraftSmartRule = (): SmartRoutingRule => ({
    id: `sr_wiz_${Date.now()}`,
    name: ruleName.trim() || 'Wizard Rule',
    enabled: true,
    order: Number(order) || 1,
    matchType,
    matchValue: matchValue.trim(),
    target,
  });

  const buildDraftStaticRoute = (): StaticRoute => ({
    id: `rt_wiz_${Date.now()}`,
    name: routeName.trim() || 'Wizard Route',
    enabled: true,
    network: network.trim(),
    gateway: gateway.trim(),
    interface: iface.trim(),
    metric: Number(metric) || 0,
  });

  const runValidation = async () => {
    setLintLoading(true);
    try {
      const payload =
        mode === 'smart_routing'
          ? { rule: buildDraftSmartRule() }
          : { staticRoute: buildDraftStaticRoute() };
      const res = await api.validateRoutingWizard(payload);
      setLint(res);
    } catch (e) {
      setLint({
        valid: false,
        errors: [
          {
            severity: 'error',
            code: 'API_ERROR',
            message: e instanceof Error ? e.message : 'Validation failed',
          },
        ],
        warnings: [],
      });
    } finally {
      setLintLoading(false);
    }
  };

  useEffect(() => {
    if (step === 3) {
      runValidation();
      if (!simTarget) {
        if (mode === 'smart_routing' && matchType === 'domain_suffix' && matchValue) {
          setSimTarget(matchValue.replace(/^\*\./, 'app.'));
        } else if (mode === 'smart_routing' && matchType === 'ip_cidr' && matchValue) {
          setSimTarget(matchValue.split('/')[0]);
        } else if (mode === 'static_route' && network) {
          setSimTarget(network.split('/')[0]);
        }
      }
    }
  }, [step]);

  const handleSimulate = async () => {
    if (!simTarget.trim()) return;
    setSimErr('');
    try {
      const payload =
        mode === 'smart_routing'
          ? { target: simTarget.trim(), rule: buildDraftSmartRule() }
          : { target: simTarget.trim(), staticRoute: buildDraftStaticRoute() };
      const res = await api.simulateRoutingWizard(payload);
      setSimResult(res);
    } catch (e) {
      setSimErr(e instanceof Error ? e.message : 'Simulation failed');
    }
  };

  const applyPreset = (preset: 'bypass_sites' | 'subnet_wg' | 'local_direct') => {
    if (preset === 'bypass_sites') {
      setMode('smart_routing');
      setRuleName(ru ? 'Обход для выбранных сайтов' : 'Bypass for Selected Sites');
      setMatchType('domain_suffix');
      setMatchValue('example.com');
      setTarget('PROXY');
      setOrder(1);
    } else if (preset === 'subnet_wg') {
      setMode('static_route');
      setRouteName(ru ? 'Подсеть через WireGuard' : 'Subnet via WireGuard');
      setNetwork('10.10.0.0/24');
      setGateway('');
      setIface(wgIfaces[0]?.name || 'wg0');
      setMetric(10);
    } else {
      setMode('smart_routing');
      setRuleName(ru ? 'Прямой доступ к локальным ресурсам' : 'Direct Local Resources');
      if (ipGroups.length > 0) {
        setMatchType('ip_group');
        setMatchValue(ipGroups[0].id);
      } else {
        setMatchType('ip_cidr');
        setMatchValue('192.168.10.0/24');
      }
      setTarget('DIRECT');
      setOrder(1);
    }
  };

  const handleApply = () => {
    if (!lint?.valid) return;
    if (mode === 'smart_routing') {
      onApplySmartRule(buildDraftSmartRule());
    } else {
      onApplyStaticRoute(buildDraftStaticRoute());
    }
    onClose();
  };

  return (
    <div className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50">
      <div className="bg-slate-900 border border-slate-700 rounded-xl max-w-2xl w-full p-5 space-y-4 shadow-2xl">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2">
            <Wand2 className="w-5 h-5 text-emerald-400" />
            <h3 className="text-sm font-semibold text-white">
              {ru ? 'Мастер правил маршрутизации' : 'Routing Rules Wizard'}
            </h3>
            <span className="text-xs text-slate-400 bg-slate-800 px-2 py-0.5 rounded">
              {ru ? `Шаг ${step} из 3` : `Step ${step} of 3`}
            </span>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Step 1: What to route */}
        {step === 1 && (
          <div className="space-y-4 text-xs">
            <div>
              <div className="text-slate-400 mb-2 font-medium">
                {ru ? 'Быстрые пресеты:' : 'Quick Presets:'}
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                <button
                  type="button"
                  onClick={() => applyPreset('bypass_sites')}
                  className="text-left p-2.5 rounded border border-slate-700 bg-slate-950/60 hover:border-emerald-500/50 text-slate-200"
                >
                  <div className="font-medium text-emerald-300">
                    {ru ? 'Обход для сайтов' : 'Site Bypass'}
                  </div>
                  <div className="text-[11px] text-slate-400">domain_suffix → PROXY</div>
                </button>
                <button
                  type="button"
                  onClick={() => applyPreset('subnet_wg')}
                  className="text-left p-2.5 rounded border border-slate-700 bg-slate-950/60 hover:border-emerald-500/50 text-slate-200"
                >
                  <div className="font-medium text-sky-300">
                    {ru ? 'Подсеть через WireGuard' : 'Subnet via WireGuard'}
                  </div>
                  <div className="text-[11px] text-slate-400">Static CIDR → wg0</div>
                </button>
                <button
                  type="button"
                  onClick={() => applyPreset('local_direct')}
                  className="text-left p-2.5 rounded border border-slate-700 bg-slate-950/60 hover:border-emerald-500/50 text-slate-200"
                >
                  <div className="font-medium text-amber-300">
                    {ru ? 'Локальные ресурсы напрямую' : 'Local Direct'}
                  </div>
                  <div className="text-[11px] text-slate-400">IPGroup / CIDR → DIRECT</div>
                </button>
              </div>
            </div>

            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => setMode('smart_routing')}
                className={`flex-1 py-2 rounded border font-medium ${
                  mode === 'smart_routing'
                    ? 'bg-emerald-600/20 border-emerald-500 text-emerald-300'
                    : 'bg-slate-950 border-slate-800 text-slate-400'
                }`}
              >
                Smart Routing (Mihomo)
              </button>
              <button
                type="button"
                onClick={() => setMode('static_route')}
                className={`flex-1 py-2 rounded border font-medium ${
                  mode === 'static_route'
                    ? 'bg-emerald-600/20 border-emerald-500 text-emerald-300'
                    : 'bg-slate-950 border-slate-800 text-slate-400'
                }`}
              >
                {ru ? 'Статический маршрут (IPv4)' : 'Static Route (IPv4)'}
              </button>
            </div>

            {mode === 'smart_routing' ? (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    {ru ? 'Тип условия' : 'Match Type'}
                  </label>
                  <select
                    value={matchType}
                    onChange={(e) => {
                      setMatchType(e.target.value as SmartRoutingRule['matchType']);
                      setMatchValue('');
                    }}
                    className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                  >
                    <option value="domain_suffix">{ru ? 'Домен (суффикс)' : 'Domain Suffix'}</option>
                    <option value="domain_keyword">{ru ? 'Ключевое слово' : 'Domain Keyword'}</option>
                    <option value="url_group">URLGroup</option>
                    <option value="ip_cidr">IP / CIDR</option>
                    <option value="ip_group">IPGroup</option>
                    <option value="geoip">GeoIP (Country)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    {ru ? 'Значение' : 'Match Value'}
                  </label>
                  {matchType === 'url_group' ? (
                    <select
                      value={matchValue}
                      onChange={(e) => setMatchValue(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                    >
                      <option value="">{ru ? '-- Выберите URLGroup --' : '-- Select URLGroup --'}</option>
                      {urlGroups.map((ug) => (
                        <option key={ug.id} value={ug.id}>
                          {ug.name}
                        </option>
                      ))}
                    </select>
                  ) : matchType === 'ip_group' ? (
                    <select
                      value={matchValue}
                      onChange={(e) => setMatchValue(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                    >
                      <option value="">{ru ? '-- Выберите IPGroup --' : '-- Select IPGroup --'}</option>
                      {ipGroups.map((ig) => (
                        <option key={ig.id} value={ig.id}>
                          {ig.name}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input
                      value={matchValue}
                      onChange={(e) => setMatchValue(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                      placeholder={
                        matchType === 'ip_cidr'
                          ? '8.8.8.0/24'
                          : matchType === 'geoip'
                            ? 'RU'
                            : 'github.com'
                      }
                    />
                  )}
                </div>
              </div>
            ) : (
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">
                  {ru ? 'Целевая подсеть (CIDR)' : 'Destination Network (CIDR)'}
                </label>
                <input
                  value={network}
                  onChange={(e) => setNetwork(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                  placeholder="10.10.0.0/24"
                />
              </div>
            )}
          </div>
        )}

        {/* Step 2: Destination & Priority */}
        {step === 2 && (
          <div className="space-y-3 text-xs">
            {mode === 'smart_routing' ? (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    {ru ? 'Имя правила' : 'Rule Name'}
                  </label>
                  <input
                    value={ruleName}
                    onChange={(e) => setRuleName(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    {ru ? 'Куда направлять' : 'Target Action'}
                  </label>
                  <select
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                  >
                    <option value="PROXY">PROXY (VLESS Group)</option>
                    <option value="DIRECT">DIRECT</option>
                    <option value="REJECT">REJECT</option>
                    {vlessOutbounds.map((v) => (
                      <option key={v.id} value={v.id}>
                        VLESS: {v.name}
                      </option>
                    ))}
                    {wgIfaces.map((w) => (
                      <option key={w.id} value={`wg:${w.name}`}>
                        WireGuard: {w.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    {ru ? 'Приоритет (Order)' : 'Priority (Order)'}
                  </label>
                  <input
                    type="number"
                    value={order}
                    onChange={(e) => setOrder(Number(e.target.value))}
                    className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                  />
                </div>
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    {ru ? 'Имя маршрута' : 'Route Name'}
                  </label>
                  <input
                    value={routeName}
                    onChange={(e) => setRouteName(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    {ru ? 'Шлюз (IP, опционально)' : 'Gateway IP (optional)'}
                  </label>
                  <input
                    value={gateway}
                    onChange={(e) => setGateway(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                    placeholder="192.168.10.240"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    {ru ? 'Интерфейс' : 'Interface'}
                  </label>
                  <select
                    value={iface}
                    onChange={(e) => setIface(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                  >
                    <option value="">{ru ? '-- Не указан --' : '-- None --'}</option>
                    {config.interfaces.map((i) => (
                      <option key={i.id} value={i.name}>
                        {i.name} ({i.role.toUpperCase()})
                      </option>
                    ))}
                    {wgIfaces.map((w) => (
                      <option key={w.id} value={w.name}>
                        {w.name} (WireGuard)
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    {ru ? 'Метрика' : 'Metric'}
                  </label>
                  <input
                    type="number"
                    value={metric}
                    onChange={(e) => setMetric(Number(e.target.value))}
                    className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                  />
                </div>
              </div>
            )}
          </div>
        )}

        {/* Step 3: Validation & Simulation */}
        {step === 3 && (
          <div className="space-y-4 text-xs">
            {lintLoading ? (
              <div className="text-slate-400">{ru ? 'Проверка правил...' : 'Validating rules...'}</div>
            ) : (
              lint && (
                <div className="space-y-2">
                  {lint.valid && lint.warnings.length === 0 && (
                    <div className="flex items-center gap-2 bg-emerald-950/60 border border-emerald-700 text-emerald-200 px-3 py-2 rounded">
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                      <span>
                        {ru
                          ? 'Ошибок и конфликтов не обнаружено. Правило готово к применению.'
                          : 'No errors or conflicts detected. Rule is ready to apply.'}
                      </span>
                    </div>
                  )}
                  {lint.errors.map((e, i) => (
                    <div
                      key={`err_${i}`}
                      className="flex items-start gap-2 bg-rose-950/70 border border-rose-700 text-rose-200 px-3 py-2 rounded"
                    >
                      <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                      <div>
                        <span className="font-mono font-semibold">[{e.code}]</span> {e.message}
                      </div>
                    </div>
                  ))}
                  {lint.warnings.map((w, i) => (
                    <div
                      key={`warn_${i}`}
                      className="flex items-start gap-2 bg-amber-950/60 border border-amber-700 text-amber-200 px-3 py-2 rounded"
                    >
                      <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                      <div>
                        <span className="font-mono font-semibold">[{w.code}]</span> {w.message}
                      </div>
                    </div>
                  ))}
                </div>
              )
            )}

            {/* Embedded Simulator */}
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-2">
              <div className="font-medium text-slate-300">
                {ru ? 'Проверить домен / IP (Dry-Run симулятор)' : 'Test Domain / IP (Dry-Run Simulator)'}
              </div>
              <div className="flex gap-2">
                <input
                  value={simTarget}
                  onChange={(e) => setSimTarget(e.target.value)}
                  className="flex-1 bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                  placeholder="app.github.com или 10.10.0.5"
                />
                <button
                  type="button"
                  onClick={handleSimulate}
                  className="bg-sky-600 hover:bg-sky-500 text-white px-3 py-1.5 rounded inline-flex items-center gap-1 font-medium"
                >
                  <Play className="w-3.5 h-3.5" /> {ru ? 'Проверить' : 'Test'}
                </button>
              </div>
              {simErr && <div className="text-rose-400">{simErr}</div>}
              {simResult && (
                <div className="pt-2 space-y-1.5">
                  <div className="flex items-center gap-2">
                    <span className="text-slate-400">{ru ? 'Итог:' : 'Result:'}</span>
                    <span className="px-2 py-0.5 rounded bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 font-mono font-semibold">
                      {simResult.action}
                    </span>
                    {simResult.matchedRuleName && (
                      <span className="text-slate-300">({simResult.matchedRuleName})</span>
                    )}
                  </div>
                  <div className="text-[11px] text-slate-400 space-y-0.5 max-h-28 overflow-y-auto">
                    {simResult.chain.map((c, idx) => (
                      <div key={idx} className={c.matched ? 'text-emerald-300' : 'text-slate-500'}>
                        {c.matched ? '✓' : '·'} [{c.stage}] {c.ruleName || 'default'}: {c.detail}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* Footer */}
        <div className="flex items-center justify-between border-t border-slate-800 pt-3 text-xs">
          <div>
            {step > 1 && (
              <button
                type="button"
                onClick={() => setStep((s) => (s === 3 ? 2 : 1))}
                className="bg-slate-800 hover:bg-slate-700 text-slate-200 px-3 py-1.5 rounded inline-flex items-center gap-1"
              >
                <ArrowLeft className="w-3.5 h-3.5" /> {ru ? 'Назад' : 'Back'}
              </button>
            )}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="bg-slate-800 hover:bg-slate-700 text-slate-300 px-3 py-1.5 rounded"
            >
              {ru ? 'Отмена' : 'Cancel'}
            </button>
            {step < 3 ? (
              <button
                type="button"
                onClick={() => setStep((s) => (s === 1 ? 2 : 3))}
                className="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1.5 rounded inline-flex items-center gap-1 font-medium"
              >
                {ru ? 'Далее' : 'Next'} <ArrowRight className="w-3.5 h-3.5" />
              </button>
            ) : (
              <button
                type="button"
                disabled={!lint?.valid}
                onClick={handleApply}
                className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 disabled:cursor-not-allowed text-white px-3 py-1.5 rounded inline-flex items-center gap-1 font-medium"
              >
                <Check className="w-3.5 h-3.5" /> {ru ? 'Применить в черновик' : 'Add to Draft'}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
