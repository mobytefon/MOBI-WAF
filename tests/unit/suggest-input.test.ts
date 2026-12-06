/**
 * MOBI-WAF: the suggestion list under a filter value (SuggestInput): which
 * values match what was typed, and the combobox markup.
 */
import { describe, expect, it } from 'vitest';
import { createElement as h } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { SuggestInput, matchSuggestions } from '@/components/ui/SuggestInput';

const hosts = ['api.mobifone.vn', 'portal.mobifone.vn', 'MyApp.example.com', 'shop.mobifone.vn', 'api.mobifone.vn', ''];

describe('matchSuggestions', () => {
  it('offers nothing until something is typed', () => {
    expect(matchSuggestions(hosts, '')).toEqual([]);
    expect(matchSuggestions(hosts, '  ')).toEqual([]);
  });

  it('puts values starting with the text before values containing it, ignoring case', () => {
    expect(matchSuggestions(hosts, 'P')).toEqual(['portal.mobifone.vn', 'api.mobifone.vn', 'MyApp.example.com', 'shop.mobifone.vn']);
    expect(matchSuggestions(hosts, 'MOBI')).toEqual(['api.mobifone.vn', 'portal.mobifone.vn', 'shop.mobifone.vn']);
    expect(matchSuggestions(hosts, 'a')).toEqual(['api.mobifone.vn', 'portal.mobifone.vn', 'MyApp.example.com']);
    expect(matchSuggestions(hosts, 'myapp')).toEqual(['MyApp.example.com']);
  });

  it('drops an exact match and values without the text, and keeps to the limit', () => {
    expect(matchSuggestions(hosts, 'shop.mobifone.vn')).toEqual([]);
    expect(matchSuggestions(hosts, 'nothing-here')).toEqual([]);
    expect(matchSuggestions(hosts, 'mobifone', 2)).toEqual(['api.mobifone.vn', 'portal.mobifone.vn']);
  });
});

describe('SuggestInput', () => {
  it('renders a closed combobox until the field is focused', () => {
    const html = renderToStaticMarkup(
      h(SuggestInput, { value: 'api', onValueChange: () => {}, suggestions: hosts, 'aria-label': 'Host value' })
    );
    expect(html).toContain('role="combobox"');
    expect(html).toContain('aria-expanded="false"');
    expect(html).not.toContain('role="listbox"');
    expect(html).not.toContain('<datalist');
  });
});
