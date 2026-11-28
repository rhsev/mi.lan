#!/usr/bin/env ruby
# frozen_string_literal: true

# Open a file by its fileregister durable id or aka.
#
#   ref://id/<id-or-aka>   — resolve via the register CLI, open the file, and
#                            print its file:// URL.
#
# Environment (set them under script_env in milan's config.yaml):
#   GRUBBER_NOTES or GRUBBER_SET  — where the register index lives
#   REGISTER_BIN                  — path to the register binary if it is not on PATH
#   ID_FALLBACK_DIR               — a notes folder to search when the register
#                                   cannot resolve the key (see below)
#
# Why the fallback exists: register anchors a file by an extended attribute and
# a bookmark. A sync that replaces a file rather than writing into it gives the
# file a new inode and drops its attributes, and the key stops resolving. The
# same key usually also sits in the note itself, as `aliases:` in the front
# matter, and that survives any such rewrite because it is content. So when the
# register comes up empty, the folder is searched for a note carrying the key.

require "uri"
require "open3"

# milan gives scripts a UTF-8 locale, but older milans and other launchers do
# not; without one, Ruby reads register's output as US-ASCII and fails on the
# first non-ASCII path ("Pässe.md").
Encoding.default_external = Encoding::UTF_8

REGISTER = ENV["REGISTER_BIN"] || "register"
FALLBACK_DIR = ENV["ID_FALLBACK_DIR"].to_s

# Notes whose front matter lists `key` under `aliases`. Reads the head of each
# file only: the front matter is at the top, and a whole-file read of a notes
# folder is wasteful for a click that should feel instant.
#
# Returns every match. Two notes with the same alias is a fault in the notes,
# not something to resolve by picking one.
def notes_with_alias(dir, key)
  found = []
  Dir.glob(File.join(dir, "**", "*.md"), File::FNM_DOTMATCH).each do |path|
    next if File.basename(path).start_with?(".")

    # read returns nil at EOF, and with frozen string literals the "" from
    # to_s cannot be given an encoding. dup covers both.
    raw = File.open(path, "rb") { |f| f.read(1024) }
    next if raw.nil? || raw.empty?

    head = raw.dup.force_encoding(Encoding::UTF_8)
    next unless head.valid_encoding?
    next unless head.start_with?("---")

    front = head.split("---", 3)[1].to_s
    front.each_line do |line|
      next unless line.chomp =~ /\A\s*aliases\s*:(.*)\z/

      werte = Regexp.last_match(1).scan(/[\w.-]+/)
      found << path if werte.any? { |w| w.casecmp?(key) }
      break
    end
  end
  found
end

def file_url(path)
  encoded = URI::RFC2396_Parser.new.escape(path).gsub("%2F", "/")
  "file://#{encoded}"
end

key = ARGV[0].to_s
if key.empty?
  warn "usage: id/<id-or-aka>"
  exit 1
end

# An unknown key and a broken environment both exit non-zero; register's stderr
# is what tells them apart, so hand it through verbatim.
begin
  out, err, status = Open3.capture3(REGISTER, "resolve", key)
rescue Errno::ENOENT
  warn "register not found (set REGISTER_BIN or add it to PATH)"
  exit 1
end

path = out.strip
resolved = status.success? && !path.empty? && File.exist?(path)

# Both failures lead to the same place: the register cannot point at a file
# that exists. Which one it was still belongs in the log.
unless resolved
  reason = if !status.success? || path.empty?
             err.strip.empty? ? "not found: #{key}" : err.strip
           else
             "record resolves to a missing file: #{path}"
           end

  if FALLBACK_DIR.empty? || !File.directory?(FALLBACK_DIR)
    warn reason
    exit 1
  end

  matches = notes_with_alias(FALLBACK_DIR, key)
  if matches.empty?
    warn "#{reason} (no note in #{FALLBACK_DIR} carries this alias either)"
    exit 1
  end
  if matches.size > 1
    warn "#{key} is ambiguous, #{matches.size} notes carry it: #{matches.join(', ')}"
    exit 1
  end

  path = matches.first
  warn "register did not resolve #{key} (#{reason}); opened via the alias in the front matter"
end

system("open", path)
puts file_url(path)
