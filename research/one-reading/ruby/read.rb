# Reads each token with ruby-jwt, HS256. Prints each claim as '<class> <inspect>'.
require 'jwt'
require 'json'

KEY = 'provenjwt semantic pilot key 001'

def esc(s)
  return 'bytes:' + s.unpack1('H*') unless s.valid_encoding?
  '"' + s.codepoints.map { |c|
    if c == 0x22 || c == 0x5c then '\\' + c.chr
    elsif c < 0x20 || c >= 0x7f then [c].pack('U').encode('UTF-16BE').unpack('n*').map { |u| format('\\u%04x', u) }.join
    else c.chr
    end
  }.join + '"'
rescue StandardError => e
  'unprintable:' + e.class.name + ':' + s.b.unpack1('H*')
end

def show(v) = v.is_a?(String) ? 'String ' + esc(v) : "#{v.class} #{v.inspect}"

res = {}
JSON.parse(File.read('/s/tokens.json')).each do |name, t|
  c, = JWT.decode(t, KEY, true, { algorithm: 'HS256' })
  res[name] = %w[role uid exp].to_h { |k| [k, c.key?(k) ? show(c[k]) : '-'] }
rescue StandardError => e
  res[name] = "reject: #{e.class}"
end
puts JSON.generate(res)
