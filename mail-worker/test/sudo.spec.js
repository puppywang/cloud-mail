import { describe, it, expect, vi, beforeEach } from 'vitest';

const state = vi.hoisted(() => ({
	kv: new Map(),
	users: new Map(),
	accounts: new Map(),
	roles: new Map(),
	permKeysByUser: new Map(),
	insertedEmails: [],
	resendCalls: [],
	updateUserInfoCalls: [],
	incrSendCountCalls: [],
	lastResendError: null,
}));

function clone(obj) {
	return obj ? JSON.parse(JSON.stringify(obj)) : obj;
}

const mockOrm = vi.hoisted(() => {
	return () => ({
		select: () => ({
			from: () => ({
				where: (cond) => ({
					get: async () => {
						// Extract numeric userId from drizzle eq/and condition tree
						const findIds = (node, out = []) => {
							if (!node || typeof node !== 'object') return out;
							if (typeof node.value === 'number') out.push(node.value);
							if (Array.isArray(node.queryChunks)) {
								for (const ch of node.queryChunks) findIds(ch, out);
							}
							return out;
						};
						const ids = findIds(cond);
						const userId = ids[0];
						const u = state.users.get(Number(userId));
						if (!u) return null;
						const requiresNormal = ids.length > 1;
						if (requiresNormal && u.isDel !== 0) return null;
						return clone(u);
					},
				}),
			}),
		}),
		insert: () => ({
			values: (data) => ({
				returning: () => ({
					get: async () => {
						const row = { emailId: 100 + state.insertedEmails.length, ...data };
						state.insertedEmails.push(row);
						return row;
					},
				}),
			}),
		}),
	});
});

vi.mock('../src/entity/orm', () => ({ default: mockOrm }));

vi.mock('../src/service/user-service', async (importOriginal) => {
	const actual = await importOriginal();
	const svc = actual.default;
	return {
		default: {
			...svc,
			selectById: vi.fn(async (_c, userId) => {
				const u = state.users.get(Number(userId));
				return u && u.isDel === 0 ? clone(u) : null;
			}),
			selectByIdIncludeDel: vi.fn(async (_c, userId) => {
				const u = state.users.get(Number(userId));
				return u ? clone(u) : null;
			}),
			updateUserInfo: vi.fn(async (_c, userId) => {
				state.updateUserInfoCalls.push(Number(userId));
			}),
			incrUserSendCount: vi.fn(async (_c, qty, userId) => {
				state.incrSendCountCalls.push({ qty, userId });
			}),
		},
	};
});

vi.mock('../src/service/account-service', () => ({
	default: {
		selectByEmailIncludeDel: vi.fn(async (_c, email) => {
			return clone([...state.accounts.values()].find((a) => a.email === email) || null);
		}),
		selectById: vi.fn(async (_c, accountId) => {
			return clone(state.accounts.get(Number(accountId)) || null);
		}),
	},
}));

vi.mock('../src/service/role-service', () => ({
	default: {
		selectById: vi.fn(async (_c, roleId) => clone(state.roles.get(Number(roleId)) || null)),
		hasAvailDomainPerm: vi.fn((availDomain, email) => {
			if (!availDomain) return true;
			const domain = email.split('@')[1];
			return availDomain.split(',').includes(domain);
		}),
	},
}));

vi.mock('../src/service/perm-service', () => ({
	default: {
		userPermKeys: vi.fn(async (_c, userId) => [...(state.permKeysByUser.get(Number(userId)) || [])]),
	},
}));

vi.mock('../src/service/setting-service', () => ({
	default: {
		query: vi.fn(async () => ({
			resendTokens: { 'btuu.de': 're_test_token' },
			r2Domain: 'https://r2.btuu.de',
			send: 0,
		})),
	},
}));

vi.mock('../src/service/att-service', () => ({
	default: {
		toImageUrlHtml: vi.fn(async (_c, content) => ({ attDataList: [], html: content || '' })),
		saveArticleAtt: vi.fn(async () => {}),
		saveSendAtt: vi.fn(async () => {}),
		selectByEmailIds: vi.fn(async () => []),
	},
}));

vi.mock('resend', () => ({
	Resend: class MockResend {
		constructor() {
			this.emails = {
				send: async (form) => {
					state.resendCalls.push(form);
					if (state.lastResendError) {
						return { data: null, error: { message: state.lastResendError } };
					}
					return { data: { id: 'resend_123' }, error: null };
				},
			};
			this.batch = {
				send: async (forms) => {
					state.resendCalls.push(...forms);
					return { data: { data: forms.map((_, i) => ({ id: `resend_${i}` })) }, error: null };
				},
			};
		}
	},
}));

import app from '../src/hono/hono';
import '../src/security/security';
import '../src/api/user-api';
import '../src/api/my-api';
import '../src/api/login-api';
import '../src/api/email-api';
import jwtUtils from '../src/utils/jwt-utils';
import KvConst from '../src/const/kv-const';

function createEnv() {
	return {
		admin: 'admin@btuu.de',
		jwt_secret: 'super-secret-jwt-key-for-tests',
		domain: ['btuu.de'],
		r2: {},
		kv: {
			get: vi.fn(async (key, opts) => {
				const raw = state.kv.get(key);
				if (raw === undefined) return null;
				if (opts?.type === 'json') return JSON.parse(raw);
				return raw;
			}),
			put: vi.fn(async (key, val) => {
				state.kv.set(key, typeof val === 'string' ? val : JSON.stringify(val));
			}),
			delete: vi.fn(async (key) => {
				state.kv.delete(key);
			}),
		},
	};
}

async function reqJson(env, path, { method = 'GET', token, body } = {}) {
	const headers = { 'accept-language': 'zh' };
	if (token) headers.Authorization = token;
	if (body !== undefined) headers['content-type'] = 'application/json';
	const res = await app.request(
		`http://localhost${path}`,
		{
			method,
			headers,
			body: body !== undefined ? JSON.stringify(body) : undefined,
		},
		env
	);
	return res.json();
}

describe('Admin Sudo (Impersonation)', () => {
	let env;
	let adminToken;
	let normalToken;
	let powerUserToken;

	beforeEach(async () => {
		state.kv.clear();
		state.users.clear();
		state.accounts.clear();
		state.roles.clear();
		state.permKeysByUser.clear();
		state.insertedEmails.length = 0;
		state.resendCalls.length = 0;
		state.updateUserInfoCalls.length = 0;
		state.incrSendCountCalls.length = 0;
		state.lastResendError = null;

		env = createEnv();

		state.roles.set(1, { roleId: 1, name: 'admin', sendType: 'count', sendCount: 0, availDomain: '' });
		state.roles.set(2, { roleId: 2, name: 'restricted', sendType: 'ban', sendCount: 0, availDomain: 'other.de' });
		state.roles.set(3, { roleId: 3, name: 'limited', sendType: 'day', sendCount: 1, availDomain: 'other.de' });

		state.users.set(1, { userId: 1, email: 'admin@btuu.de', type: 1, isDel: 0, status: 0, sendCount: 0 });
		state.users.set(2, { userId: 2, email: 'alice@btuu.de', type: 2, isDel: 0, status: 0, sendCount: 0 });
		state.users.set(3, { userId: 3, email: 'deleted@btuu.de', type: 2, isDel: 1, status: 0, sendCount: 0 });
		state.users.set(4, { userId: 4, email: 'power@btuu.de', type: 3, isDel: 0, status: 0, sendCount: 1 });

		state.accounts.set(10, { accountId: 10, userId: 1, email: 'admin@btuu.de', name: 'Admin', isDel: 0 });
		state.accounts.set(20, { accountId: 20, userId: 2, email: 'alice@btuu.de', name: 'Alice', isDel: 0 });
		state.accounts.set(30, { accountId: 30, userId: 3, email: 'deleted@btuu.de', name: 'Deleted', isDel: 1 });
		state.accounts.set(40, { accountId: 40, userId: 4, email: 'power@btuu.de', name: 'Power', isDel: 0 });

		// Alice has no email:send / email:delete / account:query, only my:delete
		state.permKeysByUser.set(2, ['my:delete']);
		// Power user has user:* permissions, still NOT root
		state.permKeysByUser.set(4, ['user:query', 'user:add', 'user:delete', 'user:set-pwd', 'user:set-status', 'user:set-type']);

		const today = new Date().toISOString();
		state.kv.set(
			KvConst.AUTH_INFO + 1,
			JSON.stringify({ tokens: ['admin-uuid-1'], user: state.users.get(1), refreshTime: today })
		);
		state.kv.set(
			KvConst.AUTH_INFO + 2,
			JSON.stringify({ tokens: ['alice-uuid-1'], user: state.users.get(2), refreshTime: today })
		);
		state.kv.set(
			KvConst.AUTH_INFO + 4,
			JSON.stringify({ tokens: ['power-uuid-1'], user: state.users.get(4), refreshTime: today })
		);

		adminToken = await jwtUtils.generateToken({ env }, { userId: 1, token: 'admin-uuid-1' });
		normalToken = await jwtUtils.generateToken({ env }, { userId: 2, token: 'alice-uuid-1' });
		powerUserToken = await jwtUtils.generateToken({ env }, { userId: 4, token: 'power-uuid-1' });
	});

	it('allows root admin to issue a sudo token for another active user', async () => {
		const res = await reqJson(env, '/user/sudo', { method: 'POST', token: adminToken, body: { userId: 2 } });
		expect(res.code).toBe(200);
		expect(res.data.userId).toBe(2);
		expect(res.data.email).toBe('alice@btuu.de');
		expect(res.data.token).toBeTruthy();

		const payload = await jwtUtils.verifyToken({ env }, res.data.token);
		expect(payload.userId).toBe(2);
		expect(payload.impersonatorUserId).toBe(1);
		expect(payload.token).toBe('admin-uuid-1');
		expect(payload.exp).toBeGreaterThan(payload.iat);
	});

	it('rejects non-root and high-perm non-root users from calling /user/sudo', async () => {
		const r1 = await reqJson(env, '/user/sudo', { method: 'POST', token: normalToken, body: { userId: 1 } });
		expect(r1.code).toBe(403);

		const r2 = await reqJson(env, '/user/sudo', { method: 'POST', token: powerUserToken, body: { userId: 2 } });
		expect(r2.code).toBe(403);
	});

	it('rejects sudo to self, missing user, and soft-deleted user', async () => {
		const selfRes = await reqJson(env, '/user/sudo', { method: 'POST', token: adminToken, body: { userId: 1 } });
		expect(selfRes.code).not.toBe(200);

		const missingRes = await reqJson(env, '/user/sudo', { method: 'POST', token: adminToken, body: { userId: 999 } });
		expect(missingRes.code).not.toBe(200);

		const delRes = await reqJson(env, '/user/sudo', { method: 'POST', token: adminToken, body: { userId: 3 } });
		expect(delRes.code).not.toBe(200);
	});

	it('forbids nested sudo while impersonating', async () => {
		const sudo = await reqJson(env, '/user/sudo', { method: 'POST', token: adminToken, body: { userId: 2 } });
		const nested = await reqJson(env, '/user/sudo', { method: 'POST', token: sudo.data.token, body: { userId: 4 } });
		expect(nested.code).toBe(403);
	});

	it('returns impersonation metadata & effective mailbox perms on /my/loginUserInfo without polluting user activity', async () => {
		const sudo = await reqJson(env, '/user/sudo', { method: 'POST', token: adminToken, body: { userId: 2 } });
		const info = await reqJson(env, '/my/loginUserInfo', { token: sudo.data.token });
		expect(info.code).toBe(200);
		expect(info.data.userId).toBe(2);
		expect(info.data.email).toBe('alice@btuu.de');
		expect(info.data.isAdmin).toBe(false);
		expect(info.data.impersonating).toBe(true);
		expect(info.data.impersonatorEmail).toBe('admin@btuu.de');
		expect(info.data.permKeys).toContain('email:send');
		expect(info.data.permKeys).toContain('email:delete');
		expect(info.data.permKeys).toContain('account:query');
		expect(info.data.permKeys).not.toContain('my:delete');
		expect(state.updateUserInfoCalls).toHaveLength(0);
	});

	it('blocks destructive /my/delete and /my/resetPassword routes in sudo mode', async () => {
		const sudo = await reqJson(env, '/user/sudo', { method: 'POST', token: adminToken, body: { userId: 2 } });
		const del = await reqJson(env, '/my/delete', { method: 'DELETE', token: sudo.data.token });
		expect(del.code).toBe(403);

		const pwd = await reqJson(env, '/my/resetPassword', {
			method: 'PUT',
			token: sudo.data.token,
			body: { password: 'newpassword123' },
		});
		expect(pwd.code).toBe(403);
	});

	it('allows sending mail as restricted/limited user via sudo without incrementing target quota', async () => {
		const sudoAlice = await reqJson(env, '/user/sudo', { method: 'POST', token: adminToken, body: { userId: 2 } });
		const sendAlice = await reqJson(env, '/email/send', {
			method: 'POST',
			token: sudoAlice.data.token,
			body: {
				accountId: 20,
				name: 'Alice',
				sendType: 'send',
				receiveEmail: ['dest@example.com'],
				manyType: 'normal',
				text: 'hello',
				content: '<p>hello</p>',
				subject: 'hi',
				attachments: [],
			},
		});
		expect(sendAlice.code).toBe(200);
		expect(state.resendCalls).toHaveLength(1);
		expect(state.resendCalls[0].from).toBe('Alice <alice@btuu.de>');
		expect(state.insertedEmails[0].userId).toBe(2);
		expect(state.incrSendCountCalls).toHaveLength(0);

		const sudoPower = await reqJson(env, '/user/sudo', { method: 'POST', token: adminToken, body: { userId: 4 } });
		const sendPower = await reqJson(env, '/email/send', {
			method: 'POST',
			token: sudoPower.data.token,
			body: {
				accountId: 40,
				name: 'Power',
				sendType: 'send',
				receiveEmail: ['dest2@example.com'],
				manyType: 'normal',
				text: 'hello2',
				content: '<p>hello2</p>',
				subject: 'hi2',
				attachments: [],
			},
		});
		expect(sendPower.code).toBe(200);
		expect(state.incrSendCountCalls).toHaveLength(0);
	});

	it('does not mutate admin or target KV tokens on DELETE /logout while impersonating', async () => {
		const sudo = await reqJson(env, '/user/sudo', { method: 'POST', token: adminToken, body: { userId: 2 } });
		const res = await reqJson(env, '/logout', { method: 'DELETE', token: sudo.data.token });
		expect(res.code).toBe(200);

		const adminAuth = JSON.parse(state.kv.get(KvConst.AUTH_INFO + 1));
		const aliceAuth = JSON.parse(state.kv.get(KvConst.AUTH_INFO + 2));
		expect(adminAuth.tokens).toContain('admin-uuid-1');
		expect(aliceAuth.tokens).toContain('alice-uuid-1');
	});

	it('immediately invalidates sudo token when admin session is removed from KV', async () => {
		const sudo = await reqJson(env, '/user/sudo', { method: 'POST', token: adminToken, body: { userId: 2 } });
		state.kv.delete(KvConst.AUTH_INFO + 1);
		const info = await reqJson(env, '/my/loginUserInfo', { token: sudo.data.token });
		expect(info.code).toBe(401);
	});
});
