'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

const zh = /^zh/i.test(document.documentElement.lang || navigator.language);
const tr = (en, cn) => zh ? cn : en;
const text = value => document.createTextNode(String(value));
const readStatus = rpc.declare({ object: 'rdp-broker', method: 'status', reject: true });
const methods = {};
for (const method of ['preview', 'apply', 'start', 'stop', 'restart', 'forget']) {
	methods[method] = rpc.declare({
		object: 'rdp-broker', method, reject: true,
		params: ['link', 'port', 'boot', 'confirm', 'revision', 'node']
	});
}

const actions = {
	start: tr('Start', '启动'),
	stop: tr('Stop', '停止'),
	restart: tr('Restart', '重启'),
	forget: tr('Remove connection', '移除连接'),
	apply: tr('Save and connect', '保存并连接')
};
const errors = {
	passwall: tr('PassWall is unavailable. Install PassWall to manage a local node.', '未检测到可用的 PassWall。安装后即可管理本机节点。'),
	passwall_removed: tr('PassWall is unavailable. Remove the connection to clear its unused node or reinstall PassWall.', 'PassWall 已不可用。可移除连接并清理未被引用的节点，或重新安装 PassWall。'),
	engine: tr('Install the PassWall sing-box or Xray backend to use device rules.', '请安装 PassWall 的 sing-box 或 Xray 后端以使用设备分流。'),
	foreign: tr('A node was edited elsewhere or has the same name. Resolve the conflict in PassWall first.', '同名节点已存在，或节点已被其他人编辑。请先在 PassWall 中处理冲突。'),
	deleted: tr('Node removed in PassWall. Remove the saved connection here before adding it again.', '节点已在 PassWall 中移除。重新添加前请先在此移除连接。'),
	pending: tr('Apply or revert pending PassWall changes first.', '请先在 PassWall 中应用或撤销待保存的更改。'),
	node_in_use: tr('Switch devices and policies away from this node in PassWall before changing its port or removing it.', '节点仍在使用。请先在 PassWall 切换引用它的设备和策略，再改端口或移除连接。'),
	node_failed: tr('Could not save the PassWall node. Review the current connection and try again.', '未能保存 PassWall 节点，请检查当前连接后重试。'),
	invalid_request: tr('The settings are incomplete. Refresh this page and try again.', '设置不完整，请刷新页面后重试。'),
	invalid_link: tr('Paste a valid connection link with its certificate pin.', '请粘贴包含证书指纹的有效链接。'),
	invalid_port: tr('Choose a port from 1024 to 65535.', '端口范围为 1024 到 65535。'),
	port_in_use: tr('Another service is using this port. Choose another.', '端口已被占用，请选择其他端口。'),
	storage: tr('Check the private configuration directory and its permissions.', '请检查私有配置目录及其权限。'),
	changed: tr('The connection changed. Reload before editing.', '连接设置已更改，请刷新后再编辑。'),
	busy: tr('A change is in progress. Try again shortly.', '正在应用更改，请稍后重试。'),
	status: tr('Could not verify the running client.', '无法验证后台客户端，请检查运行状态。'),
	start: tr('Could not connect. Check the server and link, then retry.', '连接失败，请检查服务器和链接后重试。'),
	stop: tr('The client has not stopped. Review its status.', '客户端未能停止，请检查状态。'),
	rollback: tr('Could not restore the previous state. Check the service before retrying.', '未能恢复之前的状态，请先检查服务。'),
	boot: tr('Could not change automatic startup.', '无法修改开机启动。')
};
const style = `
#rb { max-width: 900px; --rb-border: rgba(127,139,152,.28); }
#rb .rb-panel { border:1px solid var(--rb-border); border-radius:10px; padding:1.25rem; margin-bottom:1rem; background:rgba(128,145,164,.035); }
#rb .rb-line, #rb .rb-action { display:flex; flex-wrap:wrap; gap:.65rem; align-items:center; }
#rb .rb-line { justify-content:space-between; }
#rb .rb-hint { opacity:.8; font-size:.94em; margin:.35rem 0 .65rem; }
#rb .rb-meter { display:grid; grid-template-columns:repeat(4,1fr); border-top:1px solid var(--rb-border); margin-top:1rem; padding-top:1rem; gap:1rem; }
#rb .rb-meter strong { display:block; font-size:1.15rem; font-variant-numeric:tabular-nums; }
#rb .rb-state { font-weight:600; font-size:1.2rem; display:flex; gap:.55rem; align-items:center }
#rb .rb-state:before { content:""; border-radius:50%; width:.65rem; height:.65rem; background:#8a97a5; }
#rb [data-state="connected"]:before { background:#0da080; box-shadow:0 0 0 4px #0da08021; }
#rb [data-state="connecting"]:before { background:#c48937; }
#rb [data-state="error"]:before,#rb [data-state="unknown"]:before { background:#c55742; }
#rb .rb-fields { display:grid; grid-template-columns:minmax(0,1fr) 9rem; gap:.95rem; }
#rb .rb-fields > label { display:flex; flex-direction:column; min-width:0; align-items:stretch; }
#rb .rb-fields input { display:block; width:100%; max-width:none; min-width:0; box-sizing:border-box; font-family:inherit; margin-top:.4rem; }
#rb .rb-check { display:flex; align-items:center; gap:.65rem; margin:1rem 0; }
#rb .rb-check input { margin:0; }
#rb .rb-submit { margin-top:1.25rem; border-top:1px solid var(--rb-border); padding-top:1rem; }
#rb [hidden] {display:none !important}
#rb .rb-warning {margin:.8rem 0 0; padding:.7rem; border-left:3px solid #d18824; background:rgba(212,136,35,.08);}
@media(max-width:640px){#rb .rb-meter{grid-template-columns:1fr 1fr}#rb .rb-fields{grid-template-columns:1fr}#rb .rb-panel{padding:.85rem}}
`;

function button(label, fn, extra) {
	return E('button', { 'type':'button', 'class':'cbi-button ' + (extra || ''), 'click': fn }, [ text(label) ]);
}

function formatBytes(v) {
	if (!v) return '0 B';
	const i = Math.min(4, Math.floor(Math.log(v) / Math.log(1024)));
	return (v / Math.pow(1024, i)).toFixed(i ? 1 : 0) + ' ' + ['B', 'KiB', 'MiB', 'GiB', 'TiB'][i];
}

return view.extend({
	load: function() { return readStatus(); },

	render: function(first) {
		let busy = false, saved = first, seq = 0;
		const readOnly = !L.hasViewPermission();
		const plain = location.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
		const link = E('input', { type:'password', autocomplete:'new-password', spellcheck:'false', maxlength:8192, id:'rb-link' });
		const port = E('input', { type:'number', min:1024, max:65535, step:1, id:'rb-port' });
		const boot = E('input', { type:'checkbox', id:'rb-boot' });
		const node = E('input', { type:'checkbox', id:'rb-node' });
		const owner = E('span');
		const nodeHelp = E('div', { 'class':'rb-hint' });
		const state = E('div', { 'class':'rb-state', 'role':'status' });
		const sub = E('div', { 'class':'rb-hint' });
		const warn = E('div', { 'class':'rb-warning', role:'alert', hidden:true });
		const meter = E('div', { 'class':'rb-meter' });
		const run = button(actions.start, () => confirm('start'), 'cbi-button-apply');
		const stop = button(actions.stop, () => confirm('stop'));
		const restart = button(actions.restart, () => confirm('restart'));
		const remove = button(actions.forget, () => confirm('forget'), 'cbi-button-negative');
		const review = button(tr('Review changes', '检查更改'), () => preview(), 'cbi-button-apply');
		const cancel = button(tr('Reset', '重置'), () => reset(saved));
		const root = E('div', { id:'rb' }, [
			E('style', {}, [ text(style) ]),
			E('h2', {}, [ text('RDP Broker') ]),
			E('section', { 'class':'rb-panel' }, [
				E('div', { 'class':'rb-line' }, [
					E('div', {}, [ state, sub ]),
					E('div', { 'class':'rb-action' }, [ run, restart, stop ])
				]),
				warn, meter
			]),
			E('section', { 'class':'rb-panel' }, [
				E('h3', {}, [text(tr('Router connection', '路由器连接'))]),
				E('div', { 'class':'rb-warning', hidden: !plain }, [
					text(tr('You are using HTTP. Use a trusted HTTPS session before pasting a private link.', '当前使用 HTTP。请通过可信的 HTTPS 管理页面粘贴私密链接。'))
				]),
				E('div', { 'class':'rb-fields' }, [
					E('label', { 'for':'rb-link' }, [text(tr('Private connection link', '私密链接')), link]),
					E('label', { 'for':'rb-port' }, [text(tr('Local port', '本机端口')), port])
				]),
				E('div', { 'class':'rb-hint' }, [ text(tr('Only the router can reach this listener. The saved link stays hidden.', '仅路由器本机可以访问这个端口。保存后的链接不会回显。')) ]),
				E('label', { 'class':'rb-check' }, [ boot, text(tr('Connect at startup', '开机时连接')) ]),
				E('label', { 'class':'rb-check' }, [node, owner]),
				nodeHelp,
				E('div', { 'class':'rb-line rb-submit' }, [
					E('div', { 'class':'rb-action' }, [review, cancel]), remove
				])
			])
		]);
		function notice(code) {
			ui.addNotification(null, E('p', {}, [text(errors[code] || tr('Operation failed. Refresh the page and retry.', '操作失败，请刷新页面后重试。'))]), 'error');
		}
		function reset(s) {
			link.value = '';
			link.placeholder = s.configured ? tr('Leave blank to keep the saved link', '留空继续使用已保存的链接') : 'rdpbroker://…';
			port.value = s.configured_port || 1080;
			boot.checked = s.configured ? !!s.boot : true;
			const pw = s.passwall || {};
			node.checked = !!pw.managed || (!s.configured && !!pw.engine && !pw.issue);
			owner.textContent = pw.managed ? tr('Local node in PassWall','PassWall 本机节点') :
				tr('Add “RDP Broker” to PassWall','将“RDP Broker”节点添加到 PassWall');
		}
		function lock(value) {
			busy = value;
			root.querySelectorAll('input,button').forEach(el => { el.disabled = busy || readOnly; });
			const pw = saved.passwall || {};
			node.disabled = busy || readOnly || !!pw.managed || !!pw.issue || !pw.engine;
		}
		function renderStatus(s) {
			const pw = s.passwall || {};
			nodeHelp.replaceChildren();
			if (pw.issue) nodeHelp.textContent = errors[pw.issue] || errors.passwall;
			else if (pw.engine) nodeHelp.append(
				text(pw.engine + ' · ' + (pw.in_use ? tr('In use','正在使用') + ' · ' : '')),
				E('a', { href: L.url('admin','services','passwall','acl') }, [text(tr('Select devices in PassWall','在 PassWall 选择设备'))]),
				text(tr('. Existing routing stays unchanged.', '。不改变已有分流设置。'))
			);
			const name = s.ok && !s.configured ? 'empty' : (s.state || 'unknown');
			const names = {
				connected:tr('Connected','已连接'), connecting:tr('Connecting…','正在连接…'),
				empty:tr('Set up your first connection','设置第一个连接'), stopped:tr('Stopped','已停止'),
				error:tr('Connection failed','连接失败'), disconnected:tr('Disconnected','已断开')
			};
			state.dataset.state = name;
			state.textContent = names[name] || tr('Status unavailable','状态不可用');
			sub.textContent = !s.configured ? tr('Import a link to start.', '导入链接后即可连接。') :
				'127.0.0.1:' + s.configured_port + ' · ' + (s.boot ? tr('Boot enabled','开机启动已开') : tr('Manual start','手动启动'));
			let msg = s.error ? (errors[s.error] || tr('Refresh to retry.','请刷新重试。')) : '';
			if (s.udp === 'server_upgrade_required') msg = tr('TCP only. Upgrade the server for UDP.', '仅 TCP 可用，请升级服务端以使用 UDP。');
			if (name === 'error') {
				if (s.failure === 'cert_pin') msg = tr('Certificate mismatch. Check the server identity before replacing the link.', '证书指纹不匹配。更换链接前请核实服务器身份。');
				else if (s.failure === 'tcp_dial') msg = tr('Server unreachable. Check the network and server port. Reconnecting automatically.', '无法连接服务器，请检查网络和服务器端口。客户端会自动重试。');
				else msg = tr('Check connectivity and the server identity. The client will retry.', '请检查网络及服务器身份，客户端会自动重试。');
			}
			if (s.revision !== saved.revision && s.ok) msg = tr('Changed in another session. Reload before saving.', '设置已在其他页面更改，保存前请刷新。');
			warn.hidden = !msg;
			warn.textContent = msg;
			run.hidden = !s.configured || !!s.pid;
			stop.hidden = restart.hidden = !s.configured || !s.pid;
			remove.hidden = !s.configured;
			meter.hidden = !s.configured;
			meter.replaceChildren();
			const stats = [
				[tr('Protocols','协议'), name !== 'connected' ? '—' : s.udp === 'available' ? 'TCP + UDP' : 'TCP'],
				[tr('Latency','延迟'), s.rtt_ms != null ? s.rtt_ms + ' ms' : '—'],
				[tr('Sessions','连接数'), s.limit ? (s.pool || 0) + ' / ' + s.limit : '—'],
				[tr('Received / sent','接收 / 发送'), formatBytes(s.rx) + ' / ' + formatBytes(s.tx)]
			];
			stats.forEach(pair => meter.appendChild(E('div', {}, [E('span', { 'class':'rb-hint' }, [text(pair[0])]), E('strong', {}, [text(pair[1])])])));
		}
		function request(method, data, yes) {
			return methods[method](data.link || '', data.port || 0, !!data.boot, yes, saved.revision || '', !!data.node);
		}
		async function preview() {
			if (busy || readOnly) return;
			const data = {link:link.value, port:Number(port.value), boot:boot.checked, node:node.checked};
			if (!Number.isInteger(data.port) || data.port < 1024 || data.port > 65535) return notice('invalid_port');
			lock(true);
			try {
				const s = await request('preview', data, false);
				if (!s.ok) return notice(s.error);
				confirm('apply', data, s);
			} catch (_) { notice(); }
			finally { lock(false); }
		}
		function confirm(method, data, summary) {
			if (readOnly) return;
			const detail = summary ? [
				E('p', {}, [text(summary.endpoint + ' → 127.0.0.1:' + summary.configured_port)]),
				E('p', {}, [text(data.boot ? tr('Connect at startup.', '开机时自动连接。') : tr('Start manually after a reboot.', '重启后需手动启动。'))]),
				E('p', {}, [text(tr('This saves the private link on this router. A changed connection will restart.', '链接将保存在这台路由器上。更改当前连接会引起重连。'))])
			] : [E('p', {}, [text(method === 'forget' ? tr('Stop the client and delete the private router connection?', '停止客户端并删除路由器上的私密连接？') :
				method === 'start' ? tr('Start the saved client?', '启动已保存的连接？') : tr('Active connections will be interrupted.', '当前连接会中断。'))])];
			const back = button(tr('Cancel','取消'), () => ui.hideModal());
			const yes = button(actions[method], async () => {
				if (busy) return;
				ui.hideModal();
				seq++;
				lock(true);
				try {
					const s = await request(method, data || {}, true);
					if (!s.ok) { notice(s.error); return; }
					saved = s;
					reset(s);
					renderStatus(s);
				} catch (_) { notice(); }
				finally { lock(false); }
			}, method === 'forget' ? 'cbi-button-negative' : 'cbi-button-apply');
			if (summary && summary.passwall && summary.passwall.managed)
				detail.push(E('p', {}, [text(tr('Keep one local PassWall node. Select devices in PassWall.', '保存一个 PassWall 本机节点，设备由 PassWall 选择。'))]));
			if (method === 'forget' && (saved.passwall || {}).managed)
				detail.push(E('p', {}, [text(tr('The associated local node will also be removed if unused.', '同时移除未被引用的本机节点。'))]));
			detail.push(E('div', { 'class':'rb-action' }, [back, yes]));
			ui.showModal(actions[method], detail);
			back.focus();
		}
		reset(first);
		renderStatus(first);
		lock(false);
		poll.add(async () => {
			if (busy || !root.isConnected) return;
			const id = ++seq;
			try {
				const s = await readStatus();
				if (id === seq && !busy) renderStatus(s);
			} catch (_) {
				if (id === seq && !busy) renderStatus({ok:false, error:'status',configured:saved.configured,configured_port:saved.configured_port,boot:saved.boot});
			}
		}, 6);
		return root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
