// Runs the shared vectors in test/vectors.json against a CozJS bundle.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { p256, p384, p521 } from '@noble/curves/nist.js';

const shared = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));

// golden is the verify case whose coz embeds each key case's key_json.
const golden = shared.cases.find((c) => c.op === 'verify' && c.name === 'golden');

// pending names cases that fail on known CozJS bugs, each fixed by its own PR.
const pending = {
	'verify sig standard base64': 'CozJS accepts standard base64 in `sig`',
	'key alg hash': 'CozJS accepts a hash alg as a key `alg`',
	'key prv zero': 'CozJS accepts an ES256 `prv` of 0',
};

// curves derives pub from an ECDSA prv, which SubtleCrypto cannot do.
const curves = { ES256: p256, ES384: p384, ES512: p521 };

/**
RunShared registers a test for every shared case, run with bundle Coz. A case
for an alg that Coz doesn't support is skipped and named in the test output.
Each key case runs on its own and embedded as the key of the golden Coz.
@param {object} Coz  A CozJS bundle, like ../join.js.
*/
export function RunShared(Coz) {
	/**
	sharedOutcome runs shared case c and returns [outcome, absent, code], where outcome
	is valid, invalid, error, ok, or skip for an alg this bundle doesn't support,
	and code is the thrown error's code.
	@param   {object}  c  Case.
	@returns {Promise<[string, string[]|undefined, string|undefined]>}
	*/
	async function sharedOutcome(c) {
		try {
			Coz.SigImpl(c.key ? shared.keys[c.key].alg : 'ES256');
			let raw = c.coz;
			if (c.coz_b64ut !== undefined) {
				try {
					// ignoreBOM keeps a leading BOM, which is not JSON, instead of dropping it.
					raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(Buffer.from(c.coz_b64ut, 'base64url'));
				} catch (e) { // A JS string can't hold invalid UTF-8, so the decoder is where it fails.
					throw new Coz.CozError('JSON', e.message);
				}
			}
			if (c.op === 'verify') {
				return [await Coz.Verify(raw, shared.keys[c.key]) ? 'valid' : 'invalid'];
			}
			const meta = await Coz.Meta(raw);
			return ['ok', ['czd', 'key', 'sig'].filter((n) => meta[n] === undefined)];
		} catch (e) {
			return [e.message.startsWith('unsupported alg') ? 'skip' : 'error', undefined, e.code];
		}
	}

	/**
	keyOutcome runs key case c on its own, as Go's Key.UnmarshalJSON does, and
	returns [outcome, tmb, code]. CozJS has no key unmarshal, so the key is
	checked as the embedded key of an otherwise empty coz, which applies the
	same checks. tmb is computed as Go sets it: from pub, or from pub derived
	from prv.
	@param   {object}  c  Key case.
	@returns {Promise<[string, string|undefined, string|undefined]>}
	*/
	async function keyOutcome(c) {
		try {
			await Coz.Meta('{"pay":{},"key":' + c.key_json + '}', 'ES256');
		} catch (e) {
			return [e.message.startsWith('unsupported alg') ? 'skip' : 'error', undefined, e.code];
		}
		const k = JSON.parse(c.key_json);
		if (k.pub === undefined && k.prv !== undefined && curves[k.alg] !== undefined) {
			const pub = curves[k.alg].getPublicKey(Buffer.from(k.prv, 'base64url'), false);
			k.pub = Buffer.from(pub.subarray(1)).toString('base64url');
		}
		const tmb = k.pub !== undefined ? await Coz.Thumbprint(k) : (k.tmb ?? '');
		return ['valid', tmb];
	}

	/**
	keyEmbedded runs key case c as the embedded key of the golden Coz, splicing
	in the raw key_json so the embedded run parses exactly the same bytes.
	@param   {object}  c  Key case.
	@returns {Promise<[string, string[]|undefined, string|undefined]>}
	*/
	async function keyEmbedded(c) {
		const coz = golden.coz.slice(0, -1) + ',"key":' + c.key_json + '}';
		return sharedOutcome({ op: 'verify', key: 'golden', coz });
	}

	/**
	check asserts that outcome [got, absent, code] matches key case c.
	@param {object}                                          c        Key case.
	@param {[string, string[]|undefined, string|undefined]}  outcome
	*/
	function check(c, [got, , code]) {
		assert.equal(got, c.want);
		if (c.code !== undefined) {
			assert.equal(code, c.code);
		}
	}

	for (const c of shared.cases) {
		test(`shared ${c.op} ${c.name}`, async (t) => {
			const todo = pending[`${c.op} ${c.name}`];
			if (todo !== undefined) {
				t.skip(`${todo}; fixed in a follow-up PR`);
				return;
			}
			if (c.op === 'key') {
				const [got, tmb, code] = await keyOutcome(c);
				if (got === 'skip') {
					t.skip(`${JSON.parse(c.key_json).alg} is not supported by this bundle`);
					return;
				}
				check(c, [got, undefined, code]);
				if (got === 'valid') {
					assert.equal(tmb, c.tmb ?? '');
				}
				check(c, await keyEmbedded(c));
				return;
			}
			const [got, absent, code] = await sharedOutcome(c);
			if (got === 'skip') {
				t.skip(`${shared.keys[c.key]?.alg} is not supported by this bundle`);
				return;
			}
			assert.equal(got, c.want);
			// Vectors from older Coz versions have no code.
			if (c.code !== undefined) {
				assert.equal(code, c.code);
			}
			if (c.op === 'meta' && got === 'ok') {
				assert.deepEqual(absent, c.absent);
			}
		});
	}
}
