import { describe, expect, it } from 'vitest';
import { Scrubber } from './scrubber.js';

describe('Scrubber', () => {
  describe('Field-based scrubbing', () => {
    it('scrubs sensitive fields at any depth', () => {
      const scrubber = new Scrubber({
        fields: ['access_token'],
      });

      const input = {
        user: {
          profile: {
            settings: {
              auth: { access_token: 'secret123' },
            },
          },
        },
      };

      const { data } = scrubber.scrub(input);
      expect(data.user.profile.settings.auth.access_token).to.equal(
        '[SCRUBBED]'
      );
    });

    it('handles case-insensitive field matching', () => {
      const scrubber = new Scrubber({
        fields: ['password'],
      });

      const input = {
        Password: 'secret1',
        PASSWORD: 'secret2',
        password: 'secret3',
      };

      const { data } = scrubber.scrub(input);
      expect(data.Password).to.equal('[SCRUBBED]');
      expect(data.PASSWORD).to.equal('[SCRUBBED]');
      expect(data.password).to.equal('[SCRUBBED]');
    });

    it('supports regex field patterns', () => {
      const scrubber = new Scrubber({
        fields: [/api[-_]?key/i], // Matches api_key, api-key, apikey (case insensitive)
      });

      const input = {
        user_api_key: 'secret',
        API_KEY_V2: 'secret',
        myApiKeyHere: 'secret',
      };

      const { data } = scrubber.scrub(input);
      expect(data.user_api_key).to.equal('[SCRUBBED]');
      expect(data.API_KEY_V2).to.equal('[SCRUBBED]');
      expect(data.myApiKeyHere).to.equal('[SCRUBBED]');
    });

    it('matches every key with a global regex field pattern', () => {
      // A g-flag RegExp resumes .test() from lastIndex, so without a reset the
      // second key would be tested from the middle and missed.
      const scrubber = new Scrubber({ fields: [/token/gi] });

      const { data } = scrubber.scrub({
        access_token: 'a',
        token: 'b',
        refresh_token: 'c',
      });
      expect(data).to.deep.equal({
        access_token: '[SCRUBBED]',
        token: '[SCRUBBED]',
        refresh_token: '[SCRUBBED]',
      });
    });
  });

  describe('Path-based scrubbing', () => {
    it('scrubs specific paths only', () => {
      const scrubber = new Scrubber({
        paths: ['user.profile.email'],
      });

      const input = {
        user: {
          profile: { email: 'bob@example.com', name: 'Bob' },
          settings: { email: 'notifications@example.com' },
        },
      };

      const { data } = scrubber.scrub(input);
      expect(data.user.profile.email).to.equal('[SCRUBBED]');
      expect(data.user.settings.email).to.equal('notifications@example.com');
    });

    it('scrubs array items by index', () => {
      const scrubber = new Scrubber({
        paths: ['users[0].password'],
      });

      const input = {
        users: [
          { name: 'bob', password: 'secret1' },
          { name: 'alice', password: 'secret2' },
        ],
      };

      const { data } = scrubber.scrub(input);
      expect(data.users?.[0]?.password).to.equal('[SCRUBBED]');
      expect(data.users?.[1]?.password).to.equal('secret2');
    });
  });

  describe('Pattern-based scrubbing', () => {
    it('scrubs SSN patterns in strings', () => {
      const scrubber = new Scrubber({
        patterns: [/\b\d{3}-\d{2}-\d{4}\b/g],
      });

      const input = { message: 'User SSN is 123-45-6789' };
      const { data } = scrubber.scrub(input);
      expect(data.message).to.contain('[SCRUBBED]');
      expect(data.message).not.to.contain('123-45-6789');
    });

    it('scrubs email patterns in strings', () => {
      const scrubber = new Scrubber({
        patterns: [/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g],
      });

      const input = { log: 'Auth failed for user@example.com' };
      const { data } = scrubber.scrub(input);
      expect(data.log).to.contain('[SCRUBBED]');
      expect(data.log).not.to.contain('user@example.com');
    });

    it('scrubs multiple patterns in same string', () => {
      const scrubber = new Scrubber({
        patterns: [
          /\b\d{3}-\d{2}-\d{4}\b/g, // SSN
          /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g, // Email
        ],
      });

      const input = {
        log: 'User bob@example.com has SSN 123-45-6789',
      };

      const { data } = scrubber.scrub(input);
      expect(data.log).not.to.contain('bob@example.com');
      expect(data.log).not.to.contain('123-45-6789');
    });
  });

  describe('Array handling', () => {
    it('scrubs fields across all array items', () => {
      const scrubber = new Scrubber({
        fields: ['password'],
      });

      const users = [
        { name: 'bob', password: 'secret' },
        { name: 'alice', password: 'hidden' },
      ];

      const { data } = scrubber.scrub(users);
      expect(data[0]?.password).to.equal('[SCRUBBED]');
      expect(data[1]?.password).to.equal('[SCRUBBED]');
      expect(data[0]?.name).to.equal('bob');
      expect(data[1]?.name).to.equal('alice');
    });

    it('handles nested arrays', () => {
      const scrubber = new Scrubber({
        fields: ['api_key'],
      });

      const input = {
        teams: [
          {
            members: [
              { name: 'bob', api_key: 'secret1' },
              { name: 'alice', api_key: 'secret2' },
            ],
          },
        ],
      };

      const { data } = scrubber.scrub(input);
      expect(data.teams?.[0]?.members?.[0]?.api_key).to.equal('[SCRUBBED]');
      expect(data.teams?.[0]?.members?.[1]?.api_key).to.equal('[SCRUBBED]');
    });
  });

  describe('Circular reference handling', () => {
    it('handles circular references without crashing', () => {
      const scrubber = new Scrubber({ fields: [] });
      const input: any = { name: 'test' };
      input.self = input;

      const { data } = scrubber.scrub(input);
      expect(data.self).to.equal('[Circular Reference]');
    });

    it('scrubs fields before detecting circular references', () => {
      const scrubber = new Scrubber({ fields: ['password'] });
      const input: any = { name: 'test', password: 'secret' };
      input.self = input;

      const { data } = scrubber.scrub(input);
      expect(data.password).to.equal('[SCRUBBED]');
      expect(data.self).to.equal('[Circular Reference]');
    });

    it('handles nested circular references', () => {
      const scrubber = new Scrubber({ fields: [] });
      const input: any = { name: 'test', nested: { level: 1 } };
      input.self = input;
      input.nested.parent = input;

      const { data } = scrubber.scrub(input);
      expect(data.self).to.equal('[Circular Reference]');
      expect(data.nested.parent).to.equal('[Circular Reference]');
    });

    it('copies an object that appears twice in full', () => {
      const shared = { name: 'shared', password: 'secret' };
      const { data } = new Scrubber({ fields: ['password'] }).scrub({
        a: shared,
        b: shared,
      }) as any;

      expect(data.a).to.deep.equal({ name: 'shared', password: '[SCRUBBED]' });
      expect(data.b).to.deep.equal(data.a);
    });

    it('marks repeats when writing every one out would be too much', () => {
      const build = (levels: number, width: number) => {
        let next: Record<string, unknown> = { password: 'secret' };
        for (let i = 0; i < levels; i++) {
          const level: Record<string, unknown> = {};
          for (let k = 0; k < width; k++) {
            level[`k${k}`] = next;
          }
          next = level;
        }
        return next;
      };

      for (const input of [build(22, 2), build(4, 60)]) {
        const started = performance.now();
        const { data } = new Scrubber({ fields: ['password'] }).scrub(input);
        const elapsed = performance.now() - started;
        const json = JSON.stringify(data);

        expect(json).to.include('[Circular Reference]');
        expect(json).to.include('"password":"[SCRUBBED]"');
        expect(json).not.to.include('secret');
        expect(elapsed).to.be.below(1000);
      }
    });

    it('scrubs a value nearly as deep as JSON can copy', () => {
      const chain = (levels: number) => {
        let value: Record<string, unknown> = { leaf: 1 };
        for (let i = 0; i < levels; i++) {
          value = { next: value };
        }
        return value;
      };
      // How deep JSON can go depends on the stack, so find out here.
      let fits = 100;
      let overflows = 1_000_000;
      while (overflows - fits > 100) {
        const levels = Math.floor((fits + overflows) / 2);
        try {
          JSON.parse(JSON.stringify(chain(levels)));
          fits = levels;
        } catch {
          overflows = levels;
        }
      }

      const input = chain(Math.floor(fits * 0.8));
      expect(() => new Scrubber({}).scrub(input)).not.to.throw();
    });
  });

  describe('Combined modes', () => {
    it('applies field + path + pattern scrubbing together', () => {
      const scrubber = new Scrubber({
        fields: ['api_key'],
        paths: ['user.email'],
        patterns: [/\b\d{3}-\d{2}-\d{4}\b/g],
      });

      const input = {
        user: {
          email: 'bob@example.com', // Path-based
          api_key: 'secret-key-123', // Field-based
        },
        log: 'SSN: 123-45-6789', // Pattern-based
        nested: {
          service: {
            api_key: 'another-secret', // Field-based (any depth)
          },
        },
      };

      const { data, scrubbedPaths } = scrubber.scrub(input);
      expect(data.user?.email).to.equal('[SCRUBBED]');
      expect(data.user?.api_key).to.equal('[SCRUBBED]');
      expect(data.log).not.to.contain('123-45-6789');
      expect(data.nested?.service?.api_key).to.equal('[SCRUBBED]');
      expect(scrubbedPaths.length).to.be.greaterThan(0);
    });
  });

  describe('Scrub result metadata', () => {
    it('tracks scrubbed paths', () => {
      const scrubber = new Scrubber({
        fields: ['password'],
        paths: ['user.email'],
      });

      const input = {
        user: { email: 'test@example.com', password: 'secret' },
      };

      const result = scrubber.scrub(input);
      expect(result.scrubbed).to.be.true;
      expect(result.scrubbedPaths).to.include.members([
        'user.email',
        'user.password',
      ]);
    });

    it('reports scrubbed=false when nothing was scrubbed', () => {
      const scrubber = new Scrubber({
        fields: ['password'],
      });

      const input = { name: 'Bob', age: 30 };
      const result = scrubber.scrub(input);
      expect(result.scrubbed).to.be.false;
      expect(result.scrubbedPaths).to.have.length(0);
    });

    it('does not count a pattern match that is already the replacement', () => {
      // Like the Cookie patterns, this one also matches a replacement marker.
      const patterns = [/\[[A-Z]{1,32}\]|s3cr3t\w*/g];

      const scrubber = new Scrubber({ patterns });
      const once = scrubber.scrub({ msg: 'got s3cr3tA and s3cr3tB' });
      expect(once.data.msg).to.equal('got [SCRUBBED] and [SCRUBBED]');
      expect(once.scrubbedPaths).to.deep.equal(['msg']);
      const twice = scrubber.scrub(once.data);
      expect(twice.data.msg).to.equal('got [SCRUBBED] and [SCRUBBED]');
      expect(twice.scrubbed).to.be.false;
      expect(twice.scrubbedPaths).to.have.length(0);

      const redactor = new Scrubber({ patterns, replacement: '[REDACTED]' });
      expect(redactor.scrub('was [REDACTED]')).to.deep.equal({
        data: 'was [REDACTED]',
        scrubbed: false,
        scrubbedPaths: [],
        count: 0,
      });
    });

    it('counts a match that is a different marker, or starts with the replacement', () => {
      const scrubber = new Scrubber({
        patterns: [/\[[A-Z]{1,32}\][^\n]*|s3cr3t\w*/g],
      });
      for (const text of ['was [REDACTED]', 'was [SCRUBBED] s3cr3t']) {
        const result = scrubber.scrub(text);
        expect(result.data, text).to.equal('was [SCRUBBED]');
        expect(result.scrubbed, text).to.be.true;
      }
    });
  });

  describe('Immutability', () => {
    it('does not mutate original object', () => {
      const scrubber = new Scrubber({
        fields: ['password'],
      });

      const input = { user: { password: 'secret', name: 'Bob' } };
      const original = JSON.stringify(input);

      scrubber.scrub(input);

      expect(JSON.stringify(input)).to.equal(original);
      expect(input.user.password).to.equal('secret');
    });
  });

  describe('Custom replacement text', () => {
    it('uses custom replacement string', () => {
      const scrubber = new Scrubber({
        fields: ['password'],
        replacement: '***REDACTED***',
      });

      const input = { password: 'secret' };
      const { data } = scrubber.scrub(input);
      expect(data.password).to.equal('***REDACTED***');
    });
  });

  describe('Edge cases', () => {
    it('handles null values', () => {
      const scrubber = new Scrubber({ fields: ['password'] });
      const input = { user: null };
      const { data } = scrubber.scrub(input);
      expect(data.user).to.be.null;
    });

    it('handles undefined values', () => {
      const scrubber = new Scrubber({ fields: ['password'] });
      const input = { user: undefined };
      const { data } = scrubber.scrub(input);
      expect(data.user).to.be.undefined;
    });

    it('handles empty objects', () => {
      const scrubber = new Scrubber({ fields: ['password'] });
      const input = {};
      const { data } = scrubber.scrub(input);
      expect(data).to.deep.equal({});
    });

    it('handles empty arrays', () => {
      const scrubber = new Scrubber({ fields: ['password'] });
      const input: any[] = [];
      const { data } = scrubber.scrub(input);
      expect(data).to.deep.equal([]);
    });

    it('handles primitive values', () => {
      const scrubber = new Scrubber({ fields: ['password'] });
      expect(scrubber.scrub('test').data).to.equal('test');
      expect(scrubber.scrub(123).data).to.equal(123);
      expect(scrubber.scrub(true).data).to.equal(true);
    });

    it('scrubs entire array element by index path', () => {
      // Tests lines 76-78: scrubbing entire array element, not just a field
      const scrubber = new Scrubber({
        paths: ['users[0]', 'items[1]'], // Scrub specific array elements by full path
      });

      const input = {
        users: [
          { name: 'bob', email: 'bob@example.com' }, // Should be scrubbed entirely
          { name: 'alice', email: 'alice@example.com' }, // Not scrubbed
        ],
        items: [
          { id: 1, value: 'keep' }, // Not scrubbed
          { id: 2, value: 'scrub' }, // Should be scrubbed entirely
        ],
      };

      const { data } = scrubber.scrub(input);
      expect(data.users?.[0]).to.equal('[SCRUBBED]');
      expect(data.users?.[1]?.name).to.equal('alice'); // Not scrubbed
      expect(data.items?.[0]?.value).to.equal('keep'); // Not scrubbed
      expect(data.items?.[1]).to.equal('[SCRUBBED]'); // Entire element scrubbed
    });

    it('scrubs array index across all arrays', () => {
      // Tests that index-only paths (e.g., '0') scrub that index in ALL arrays
      const scrubber = new Scrubber({
        paths: ['1'], // Scrub index 1 of ANY array
      });

      const input = {
        users: [
          { name: 'bob' }, // Index 0 - not scrubbed
          { name: 'alice' }, // Index 1 - scrubbed
          { name: 'charlie' }, // Index 2 - not scrubbed
        ],
        teams: [
          { id: 'team-a' }, // Index 0 - not scrubbed
          { id: 'team-b' }, // Index 1 - scrubbed
        ],
      };

      const { data } = scrubber.scrub(input);
      expect(data.users?.[0]?.name).to.equal('bob');
      expect(data.users?.[1]).to.equal('[SCRUBBED]'); // Scrubbed by index
      expect(data.users?.[2]?.name).to.equal('charlie');
      expect(data.teams?.[0]?.id).to.equal('team-a');
      expect(data.teams?.[1]).to.equal('[SCRUBBED]'); // Scrubbed by index
    });

    it('handles deeply nested objects (10+ levels)', () => {
      // Validates discovery doc requirement: "Scrubs nested objects 10+ levels deep"
      const scrubber = new Scrubber({
        fields: ['secret'],
      });

      // Build a 15-level deep object
      const input: any = { level: 1 };
      let current = input;
      for (let i = 2; i <= 15; i++) {
        current.nested = { level: i };
        current = current.nested;
      }
      // Add secret at the deepest level
      current.secret = 'deep-secret';
      current.public = 'visible';

      const { data } = scrubber.scrub(input);

      // Navigate to the deepest level
      let deepest: any = data;
      for (let i = 1; i < 15; i++) {
        expect(deepest.level).to.equal(i);
        deepest = deepest.nested;
      }

      // Verify scrubbing worked at 15 levels deep
      expect(deepest.level).to.equal(15);
      expect(deepest.secret).to.equal('[SCRUBBED]');
      expect(deepest.public).to.equal('visible');
    });

    it('handles circular references in deep clone fallback (arrays)', () => {
      // Tests lines 166-172: circular reference deep clone for arrays
      const scrubber = new Scrubber({
        fields: ['password'],
      });

      // Create an object with circular references that will trigger the fallback clone
      const parent: any = { name: 'parent', password: 'secret' };
      const child1: any = { name: 'child1', items: [] };
      const child2 = { name: 'child2', password: 'hidden' };

      // Create circular reference in an array
      child1.items = [child2, parent]; // Array contains parent
      parent.children = [child1]; // Parent contains array with circular ref

      const { data } = scrubber.scrub(parent);

      // Verify scrubbing happened
      expect(data.password).to.equal('[SCRUBBED]');
      expect(data.children?.[0]?.name).to.equal('child1');

      // Verify circular reference was handled in the array
      expect(data.children?.[0]?.items?.[1]).to.equal('[Circular Reference]');
    });

    it('handles arrays with circular self-reference', () => {
      // Additional test for circular array deep cloning
      const scrubber = new Scrubber({
        fields: ['token'],
      });

      const obj: any = {
        token: 'secret-token',
        list: [{ name: 'item1' }],
      };
      // Array references the parent object
      obj.list.push(obj);

      const { data } = scrubber.scrub(obj);

      expect(data.token).to.equal('[SCRUBBED]');
      expect(data.list?.[0]?.name).to.equal('item1');
      expect(data.list?.[1]).to.equal('[Circular Reference]');
    });

    describe('getters that throw', () => {
      const throwing = (obj: object, key: PropertyKey) =>
        Object.defineProperty(obj, key, {
          enumerable: true,
          get() {
            throw new Error('boom');
          },
        });

      it('leaves out the property', () => {
        const input = { user: throwing({ name: 'a' }, 'secret') };

        for (const config of [{}, { errors: true }, { recursive: false }]) {
          const { data } = new Scrubber(config).scrub(input) as any;

          expect(data.user.name).to.equal('a');
          expect(data.user).not.to.have.property('secret');
        }
      });

      it('still scrubs the rest of the object', () => {
        const input = {
          password: 'hunter2',
          nested: throwing({ token: 't', note: 'ghp_abc' }, 'x'),
        };
        const { data, scrubbedPaths } = new Scrubber({
          fields: ['password', 'token'],
          patterns: [/ghp_\w+/g],
        }).scrub(input) as any;

        expect(data).to.deep.equal({
          password: '[SCRUBBED]',
          nested: { token: '[SCRUBBED]', note: '[SCRUBBED]' },
        });
        expect(scrubbedPaths).to.have.members([
          'password',
          'nested.token',
          'nested.note',
        ]);
      });

      it('leaves out the property beside a toJSON method', () => {
        const input = { when: new Date(0), user: throwing({ id: 1 }, 'x') };
        const { data } = new Scrubber({}).scrub(input) as any;

        expect(data.user).to.deep.equal({ id: 1 });
      });

      it('reads an array item whose getter throws as undefined', () => {
        const input = { list: throwing(['a', 'b'], 1) };

        for (const config of [{}, { errors: true }]) {
          const { data } = new Scrubber(config).scrub(input) as any;

          expect(data.list).to.deep.equal(['a', undefined]);
        }
      });

      it('reads a Proxy that throws listing its keys as empty', () => {
        const proxy = new Proxy(
          {},
          {
            ownKeys() {
              throw new Error('boom');
            },
          }
        );

        for (const config of [{}, { errors: true }]) {
          const { data } = new Scrubber(config).scrub({ p: proxy }) as any;

          expect(data.p).to.deep.equal({});
        }
      });

      it('leaves out the property next to an Error', () => {
        const input = {
          err: new Error('x'),
          user: throwing({ name: 'a' }, 'secret'),
        };
        const { data } = new Scrubber({ errors: true }).scrub(input) as any;

        expect(data.err.message).to.equal('x');
        expect(data.user).to.deep.equal({ name: 'a' });
      });
    });
  });

  describe('Error values', () => {
    const firstLine = (stack: unknown) => String(stack).split('\n')[0];

    it('keeps only own enumerable properties of an Error by default', () => {
      const err = Object.assign(new Error('s3cr3t /Users/jdoe/x'), {
        code: 'E1',
      });
      const input = { err, plain: new Error('x') };

      for (const config of [{}, { errors: false }]) {
        expect(new Scrubber(config).scrub(input)).to.deep.equal({
          data: { err: { code: 'E1' }, plain: {} },
          scrubbed: false,
          scrubbedPaths: [],
          count: 0,
        });
      }
    });

    it('keeps the text of Errors when errors is on', () => {
      const { data } = new Scrubber({ errors: true }).scrub({
        err: new Error('kept'),
      });

      expect((data as any).err.message).to.equal('kept');
    });

    it('keeps Errors as in 1.x when recursive is off', () => {
      const result = new Scrubber({
        errors: true,
        recursive: false,
        patterns: [/s3cr3t/g],
      }).scrub({ err: new Error('s3cr3t', { cause: new Error('s3cr3t') }) });

      expect(result).to.deep.equal({
        data: { err: {} },
        scrubbed: false,
        scrubbedPaths: [],
        count: 0,
      });
    });

    it('leaves out paths inside a value that is replaced whole', () => {
      const result = new Scrubber({ errors: true, fields: ['token'] }).scrub({
        token: { e: new Error('/Users/jdoe/x') },
        list: [new Error('/Users/jdoe/y')],
      });
      const data = result.data as any;

      expect(data.token).to.equal('[SCRUBBED]');
      expect(data.list[0].message).to.equal('/Users/[SCRUBBED]/y');
      expect(result.scrubbedPaths).to.have.members([
        'token',
        'list[0].message',
        'list[0].stack',
      ]);
    });

    it('keeps an Error at maxDepth as in 1.x instead of throwing', () => {
      const input = { a: { b: new Error('deep') } };

      expect(
        new Scrubber({
          errors: true,
          maxDepth: 2,
          maxDepthBehavior: 'throw',
        }).scrub(input).data
      ).to.deep.equal({ a: { b: {} } });
      expect(
        (new Scrubber({ errors: true, maxDepth: 3 }).scrub(input).data as any).a
          .b.message
      ).to.equal('deep');
    });

    it('converts at most 1,000 Errors in one call', () => {
      let err: Error = new Error('leaf');
      for (let i = 0; i < 3; i++) {
        err = new AggregateError(Array(100).fill(err), `level ${i}`);
      }
      const started = performance.now();
      const { data } = new Scrubber({ errors: true }).scrub(err);
      const elapsed = performance.now() - started;
      const json = JSON.stringify(data);

      expect(json.match(/"name":/g)).to.have.length(1000);
      expect(json).to.include('[MAX_ERRORS_EXCEEDED]');
      expect(elapsed).to.be.below(2000);
    });

    describe('values that share their parts', () => {
      // 2^levels paths lead to the bottom, through `levels` objects.
      const shared = (levels: number, bottom: Record<string, unknown>) => {
        let next: Record<string, unknown> = bottom;
        for (let i = 0; i < levels; i++) {
          next = { a: next, b: next };
        }
        return next;
      };
      const timed = <T>(run: () => T): [T, number] => {
        const started = performance.now();
        const result = run();
        return [result, performance.now() - started];
      };

      it('does not walk a shared object once per path', () => {
        const bottom: Record<string, unknown> = { leaf: 1 };
        const input = { x: shared(22, bottom) };
        bottom.up = input.x;

        const [result, elapsed] = timed(() =>
          new Scrubber({ errors: true }).scrub(input)
        );

        expect(result).to.deep.equal(new Scrubber({}).scrub(input));
        expect(elapsed).to.be.below(1000);
      });

      it('converts an Error that is shared many times over', () => {
        const bottom: Record<string, unknown> = {
          err: new Error('at /Users/jdoe/x.js'),
        };
        const input = { x: shared(22, bottom) };
        bottom.up = input.x;

        const [result, elapsed] = timed(() =>
          new Scrubber({ errors: true }).scrub(input)
        );
        const json = JSON.stringify(result.data);

        expect(json).not.to.include('jdoe');
        expect(json.match(/"name":/g)).to.have.length(1000);
        expect(json).to.include('[MAX_ERRORS_EXCEEDED]');
        expect(elapsed).to.be.below(1000);
      });

      it('converts at most 100,000 values inside Errors', () => {
        const err: any = new Error('top');
        err.data = shared(22, { text: 'at /Users/jdoe/x.js' });

        const [result, elapsed] = timed(() =>
          new Scrubber({ errors: true }).scrub({ err })
        );
        const json = JSON.stringify(result.data);

        expect(json).not.to.include('jdoe');
        expect(json).to.include('[MAX_ERRORS_EXCEEDED]');
        expect(json.match(/\[SCRUBBED\]/g)!.length).to.be.below(100_000);
        expect(elapsed).to.be.below(1000);
      });

      it('reports each place a shared Error is scrubbed', () => {
        const err = new Error('at /Users/jdoe/x.js');
        const result = new Scrubber({ errors: true }).scrub({
          a: { list: [err] },
          b: { list: [err] },
        });
        const data = result.data as any;

        expect(data.a.list[0]).not.to.equal(data.b.list[0]);
        expect(data.b.list[0].message).to.equal('at /Users/[SCRUBBED]/x.js');
        expect(result.scrubbedPaths).to.have.members([
          'a.list[0].message',
          'a.list[0].stack',
          'b.list[0].message',
          'b.list[0].stack',
        ]);
      });

      it('converts a shared Error found at another depth there too', () => {
        const err = new Error('at /Users/jdoe/x.js');
        const { data } = new Scrubber({ errors: true, maxDepth: 3 }).scrub({
          a: err,
          b: { c: { d: err } },
        }) as any;

        expect(data.a.message).to.equal('at /Users/[SCRUBBED]/x.js');
        // At maxDepth, it's kept as in 1.x.
        expect(data.b.c.d).to.deep.equal({});
      });
    });

    it('keeps name, message, stack and own properties, and scrubs them', () => {
      const err = Object.assign(new TypeError('bad s3cr3t value'), {
        code: 'E_BAD',
        token: 'abc',
      });
      const result = new Scrubber({
        errors: true,
        fields: ['token'],
        patterns: [/s3cr3t/g],
      }).scrub({ lastError: err });
      const data = result.data as any;

      expect(data.lastError.name).to.equal('TypeError');
      expect(data.lastError.message).to.equal('bad [SCRUBBED] value');
      expect(firstLine(data.lastError.stack)).to.equal(
        'TypeError: bad [SCRUBBED] value'
      );
      expect(data.lastError.code).to.equal('E_BAD');
      expect(data.lastError.token).to.equal('[SCRUBBED]');
      expect(result.scrubbedPaths).to.have.members([
        'lastError.message',
        'lastError.stack',
        'lastError.token',
      ]);
    });

    it('converts an Error passed to scrub itself, or inside an array', () => {
      const scrubber = new Scrubber({ errors: true });
      const top = scrubber.scrub(new Error('top')).data as any;
      const list = scrubber.scrub([new Error('item')]).data as any;

      expect(top.message).to.equal('top');
      expect(list[0].message).to.equal('item');
    });

    it('follows cause, scrubbing a cause that is not an Error', () => {
      const err = new Error('outer', {
        cause: new Error('inner', { cause: { password: 'pw', note: 'kept' } }),
      });
      const { data } = new Scrubber({
        errors: true,
        fields: ['password'],
      }).scrub(err) as any;

      expect(data.cause.message).to.equal('inner');
      expect(data.cause.cause).to.deep.equal({
        password: '[SCRUBBED]',
        note: 'kept',
      });
    });

    it('keeps the items of an AggregateError, Errors or not', () => {
      const err = new AggregateError([new Error('a'), 'b'], 'all failed');
      const { data } = new Scrubber({ errors: true }).scrub(err) as any;

      expect(data.name).to.equal('AggregateError');
      expect(data.errors[0].message).to.equal('a');
      expect(data.errors[1]).to.equal('b');
    });

    it('keeps the first 100 items of an errors list and marks the rest', () => {
      const items = Array.from({ length: 150 }, (_, i) => new Error(`e${i}`));
      const { data } = new Scrubber({ errors: true }).scrub(
        new AggregateError(items, 'many')
      ) as any;

      expect(data.errors).to.have.length(101);
      expect(data.errors[99].message).to.equal('e99');
      expect(data.errors[100]).to.equal('[MAX_ERRORS_EXCEEDED]');
    });

    it('keeps an enumerable errors property that is not a list', () => {
      const err = Object.assign(new Error('invalid'), {
        errors: { email: 'is taken' },
      });
      const { data } = new Scrubber({ errors: true }).scrub(err) as any;

      expect(data.errors).to.deep.equal({ email: 'is taken' });
    });

    it('marks a cause that loops back as circular', () => {
      const a: any = new Error('a');
      const b: any = new Error('b', { cause: a });
      a.cause = b;
      const { data } = new Scrubber({ errors: true }).scrub(a) as any;

      expect(data.cause.message).to.equal('b');
      expect(data.cause.cause).to.equal('[Circular Reference]');
    });

    it('does not mark an Error that appears twice as circular', () => {
      const shared = new Error('shared');
      const { data } = new Scrubber({ errors: true }).scrub({
        a: shared,
        b: shared,
      }) as any;

      expect(data.a.message).to.equal('shared');
      expect(data.b.message).to.equal('shared');
    });

    it('stops following cause at maxErrorDepth without throwing', () => {
      let err = new Error('e0');
      for (let i = 1; i <= 4; i++) {
        err = new Error(`e${i}`, { cause: err });
      }
      const { data } = new Scrubber({
        errors: true,
        maxErrorDepth: 2,
        maxDepthBehavior: 'throw',
      }).scrub(err) as any;

      expect(data.message).to.equal('e4');
      expect(data.cause.cause.message).to.equal('e2');
      expect(data.cause.cause.cause).to.equal('[MAX_DEPTH_EXCEEDED]');
    });

    it('follows cause 8 levels deep by default', () => {
      let err = new Error('e0');
      for (let i = 1; i <= 10; i++) {
        err = new Error(`e${i}`, { cause: err });
      }
      let data = new Scrubber({ errors: true }).scrub(err).data as any;
      for (let i = 0; i < 8; i++) {
        data = data.cause;
      }

      expect(data.message).to.equal('e2');
      expect(data.cause).to.equal('[MAX_DEPTH_EXCEEDED]');
    });

    it('leaves out a property whose getter throws', () => {
      const err = new Error('getter');
      Object.defineProperty(err, 'code', {
        enumerable: true,
        get() {
          throw new Error('boom');
        },
      });
      Object.defineProperty(err, 'cause', {
        get() {
          throw new Error('boom');
        },
      });
      const { data } = new Scrubber({ errors: true }).scrub(err) as any;

      expect(data.message).to.equal('getter');
      expect(data).not.to.have.property('code');
      expect(data).not.to.have.property('cause');
    });

    it('recognizes an Error from another realm', async () => {
      const { runInNewContext } = await import('node:vm');
      const err = runInNewContext('new Error("other realm")');
      expect(err instanceof Error).to.equal(false);

      const { data } = new Scrubber({ errors: true }).scrub({ err }) as any;

      expect(data.err.message).to.equal('other realm');
    });

    it('replaces the whole Error when its key matches a field', () => {
      const result = new Scrubber({ errors: true, fields: ['error'] }).scrub({
        error: new Error('s3cr3t'),
      });

      expect(result.data).to.deep.equal({ error: '[SCRUBBED]' });
      expect(result.scrubbedPaths).to.deep.equal(['error']);
    });

    it('keeps a __proto__ property as an own key', () => {
      const err = new Error('proto');
      Object.defineProperty(err, '__proto__', {
        value: { polluted: true },
        enumerable: true,
      });
      const { data } = new Scrubber({ errors: true }).scrub(err) as any;

      expect(Object.getPrototypeOf(data)).to.equal(null);
      expect(Object.keys(data)).to.include('__proto__');
      expect(({} as any).polluted).to.equal(undefined);
    });

    it('gives the same output for values without an Error', () => {
      const input: any = {
        user: { name: 'n', password: 'pw' },
        list: [1, 'two', { token: 't' }],
        when: new Date(0),
      };
      input.self = input;
      const config = { fields: ['password', 'token'] };

      expect(
        new Scrubber({ ...config, errors: true }).scrub(input)
      ).to.deep.equal(new Scrubber(config).scrub(input));
    });

    describe('home-directory paths', () => {
      const scrub = (value: unknown) =>
        new Scrubber({ errors: true }).scrub(value);

      it('scrubs the username from stack frames on each platform', () => {
        const err = new Error('failed');
        err.stack = [
          'Error: failed',
          '    at load (/Users/jdoe/proj/index.js:1:2)',
          '    at /home/jdoe/proj/index.js:3:4',
          '    at file:///Users/jdoe/proj/index.mjs:5:6',
          '    at run (C:\\Users\\jdoe\\proj\\index.js:7:8)',
          '    at file:///C:/Users/jdoe/proj/index.mjs:9:10',
        ].join('\n');
        const { data } = scrub(err) as any;

        expect(data.stack).not.to.include('jdoe');
        expect(data.stack).to.include('(/Users/[SCRUBBED]/proj/index.js:1:2)');
        expect(data.stack).to.include('at /home/[SCRUBBED]/proj/index.js');
        expect(data.stack).to.include('file:///Users/[SCRUBBED]/proj');
        expect(data.stack).to.include('(C:\\Users\\[SCRUBBED]\\proj');
        expect(data.stack).to.include('file:///C:/Users/[SCRUBBED]/proj');
      });

      it('scrubs the message, system error fields and causes', () => {
        const cause = Object.assign(
          new Error(
            "ENOENT: no such file or directory, open '/Users/jdoe/.netrc'"
          ),
          { code: 'ENOENT', path: '/Users/jdoe/.netrc' }
        );
        const result = scrub({ err: new Error('login failed', { cause }) });
        const data = result.data as any;

        expect(JSON.stringify(data)).not.to.include('jdoe');
        expect(data.err.cause.message).to.equal(
          "ENOENT: no such file or directory, open '/Users/[SCRUBBED]/.netrc'"
        );
        expect(data.err.cause.path).to.equal('/Users/[SCRUBBED]/.netrc');
        expect(data.err.cause.code).to.equal('ENOENT');
        expect(result.scrubbedPaths).to.include.members([
          'err.cause.message',
          'err.cause.path',
        ]);
      });

      it('scrubs a JSON-escaped Windows path', () => {
        const { data } = scrub(
          new Error('{"dir":"C:\\\\Users\\\\jdoe\\\\AppData"}')
        ) as any;

        expect(data.message).to.equal(
          '{"dir":"C:\\\\Users\\\\[SCRUBBED]\\\\AppData"}'
        );
      });

      it('lists a path once when a pattern also scrubs it', () => {
        const result = new Scrubber({
          errors: true,
          patterns: [/s3cr3t/g],
        }).scrub({
          err: new Error("s3cr3t in '/home/jdoe/x'"),
        });

        expect(
          result.scrubbedPaths.filter((path) => path === 'err.message')
        ).to.have.length(1);
      });

      it('scrubs names with spaces, any-case Windows paths and other forms', () => {
        const cases: [string, string][] = [
          ['C:\\Users\\John Smith\\x', 'C:\\Users\\[SCRUBBED]\\x'],
          ["'/Users/jane doe/proj/x'", "'/Users/[SCRUBBED]/proj/x'"],
          ['/Users/jdoe is missing', '/Users/[SCRUBBED] is missing'],
          ['c:/users/jdoe/p', 'c:/users/[SCRUBBED]/p'],
          ['C:\\USERS\\jdoe\\p', 'C:\\USERS\\[SCRUBBED]\\p'],
          [
            'C:\\Documents and Settings\\jdoe\\x',
            'C:\\Documents and Settings\\[SCRUBBED]\\x',
          ],
          ['\\\\?\\C:\\Users\\jdoe\\p', '\\\\?\\C:\\Users\\[SCRUBBED]\\p'],
          ['/mnt/c/Users/jdoe/f', '/mnt/c/Users/[SCRUBBED]/f'],
          ['ENOENT:/Users/jdoe/x', 'ENOENT:/Users/[SCRUBBED]/x'],
          ['cwd=/a;/home/jdoe/b', 'cwd=/a;/home/[SCRUBBED]/b'],
          ['PATH=/a|/home/jdoe/bin', 'PATH=/a|/home/[SCRUBBED]/bin'],
          ['{/Users/jdoe/x}', '{/Users/[SCRUBBED]/x}'],
          ['<p>/Users/jdoe/x</p>', '<p>/Users/[SCRUBBED]/x</p>'],
        ];
        for (const [text, expected] of cases) {
          expect((scrub(new Error(text)).data as any).message, text).to.equal(
            expected
          );
        }
      });

      it('scrubs long text with many home paths quickly', () => {
        const text = `${'/Users/a b c '.repeat(50_000)}${'x '.repeat(100_000)}`;
        const started = performance.now();
        scrub(new Error(text));

        expect(performance.now() - started).to.be.below(1000);
      });

      it('leaves URL paths and short paths alone', () => {
        const message =
          'GET https://example.com/home/page and https://api.example.com/Users/list failed in /Users, GET /users/me';
        const { data, scrubbedPaths } = scrub(new Error(message)) as any;

        expect(data.message).to.equal(message);
        expect(scrubbedPaths).not.to.include('message');
      });

      it('leaves home paths outside Errors alone', () => {
        const input = { dir: '/Users/jdoe/proj', note: 'see /home/jdoe' };

        expect(scrub(input)).to.deep.equal({
          data: input,
          scrubbed: false,
          scrubbedPaths: [],
          count: 0,
        });
      });
    });
  });
});
