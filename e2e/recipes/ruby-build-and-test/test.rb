require "minitest/autorun"
require "rainbow"

class SampleTest < Minitest::Test
  def test_red = assert_equal("red", Rainbow("red").to_s.gsub(/\e\[\d+m/, ""))
end
