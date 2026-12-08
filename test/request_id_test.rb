# frozen_string_literal: true

require "test_helper"
require "socket"
require "json"

# X-Request-Id out and back, and the case code of a 5xx.
class RequestIdTest < Minitest::Test
  # Answers one request with +status+, +body+ and +headers+; returns [client, seen headers, thread].
  def serve_once(status, body, headers = {}, request_id: nil)
    server = TCPServer.new("127.0.0.1", 0)
    seen = {}
    thread = Thread.new do
      conn = server.accept
      while (line = conn.gets) && line != "\r\n"
        name, value = line.split(":", 2)
        seen[name.downcase] = value.strip if value
      end
      conn.read(seen["content-length"].to_i) if seen["content-length"]
      text = JSON.generate(body)
      extra = headers.map { |k, v| "#{k}: #{v}\r\n" }.join
      conn.write("HTTP/1.1 #{status} X\r\nContent-Type: application/json\r\n#{extra}Content-Length: #{text.bytesize}\r\nConnection: close\r\n\r\n#{text}")
      conn.close
      server.close
    end
    dr = Touchque::DeviceRisk::Client.new(api_key: "tq_x", api_secret: "s", base_url: "http://127.0.0.1:#{server.addr[1]}",
                                          request_id: request_id)
    [dr, seen, thread]
  end

  def sent_with(request_id)
    dr, seen, thread = serve_once(200, { "events" => [] }, request_id: request_id)
    dr.search_events
    thread.join
    seen["x-request-id"]
  end

  def test_every_request_sends_a_generated_id_or_the_callers_own
    a = sent_with(nil)
    b = sent_with(nil)
    assert_match(/\Arq_[a-z2-7]{16}\z/, a)
    assert_match(/\Arq_[a-z2-7]{16}\z/, b)
    refute_equal a, b
    assert_equal "req-abc.123_X", sent_with(-> { "req-abc.123_X" })
    assert sent_with(-> { "has space" }).start_with?("rq_")
    assert sent_with(-> { raise "no request in scope" }).start_with?("rq_")
  end

  def test_a_5xx_carries_the_case_code_and_the_answered_request_id
    dr, _seen, thread = serve_once(500, { "error" => "internal_error", "caseCode" => "OR-7K2P-9QXM", "requestId" => "body-id" },
                                   { "X-Request-Id" => "header-id" })
    err = assert_raises(Touchque::DeviceRisk::APIError) { dr.search_events }
    thread.join
    assert_equal [500, "OR-7K2P-9QXM", "header-id"], [err.status, err.case_code, err.request_id]
  end

  def test_the_request_id_falls_back_to_the_body_then_to_the_id_sent
    dr, _seen, thread = serve_once(502, { "caseCode" => "TQ-AAAA-BBBB", "requestId" => "body-id" }, request_id: -> { "mine-1" })
    err = assert_raises(Touchque::DeviceRisk::APIError) { dr.search_events }
    thread.join
    assert_equal %w[body-id TQ-AAAA-BBBB], [err.request_id, err.case_code]
    # A 4xx body's requestId is an identification's id, never the X-Request-Id.
    dr, _seen, thread = serve_once(404, { "code" => "not_found", "requestId" => "dre_x" }, request_id: -> { "mine-1" })
    err = assert_raises(Touchque::DeviceRisk::APIError) { dr.search_events }
    thread.join
    assert_equal "mine-1", err.request_id
    assert_nil err.case_code
  end

  def test_a_network_error_carries_the_id_sent
    dr = Touchque::DeviceRisk::Client.new(api_key: "tq_x", api_secret: "s", base_url: "http://127.0.0.1:1", timeout: 2,
                                          request_id: -> { "mine-2" })
    err = assert_raises(Touchque::DeviceRisk::NetworkError) { dr.search_events }
    assert_equal "mine-2", err.request_id
  end
end
