# Albert Thomson, Dylan Burton, Johnathan Greene, Justin Khuu
# Contract Sentinel

# pytest runs the tests
import pytest
# Module under test, and the categories it describes
import prompts
from findings import Category


# ---------- System prompt ----------

# Test: every category has a description, and nothing extra
def test_every_category_described():
    assert set(prompts.CATEGORY_DESCRIPTIONS) == set(Category)

# Test: the category guide lists every category value
@pytest.mark.parametrize("category", list(Category))
def test_guide_lists_category(category):
    assert f"`{category.value}`" in prompts.CATEGORY_GUIDE

# Test: the system prompt starts with our base prompt, unchanged
def test_base_prompt_first():
    system = prompts.build_system_prompt()
    assert system.startswith(prompts.BASE_SYSTEM_PROMPT)
    assert prompts.CATEGORY_GUIDE in system

# Test: without a focus there is no focus section
def test_no_focus_by_default():
    assert "# Focus for This Audit" not in prompts.build_system_prompt()

# Test: a focus section lists the chosen categories in the standard order
def test_focus_section():
    system = prompts.build_system_prompt([Category.FRONT_RUNNING, Category.REENTRANCY,
                                          Category.REENTRANCY])
    focus = system.split("# Focus for This Audit")[1]
    assert "`reentrancy`, `front_running`" in focus
    assert "`arithmetic`" not in focus

# Test: the base prompt still has its key safety rules
@pytest.mark.parametrize("phrase", [
    "untrusted data",
    "Never mark a candidate as Verified",
    "Do not fabricate exact line numbers",
    "Do not attempt to predict or imitate what Slither",
])
def test_base_prompt_rules(phrase):
    assert phrase in prompts.BASE_SYSTEM_PROMPT


# ---------- User prompt ----------

# Test: every line of the contract is sent with its line number
def test_user_prompt_numbers_lines():
    user = prompts.build_user_prompt("pragma solidity ^0.8.0;\ncontract A {}\n")
    assert "1 | pragma solidity ^0.8.0;" in user
    assert "2 | contract A {}" in user
    assert user.count("<source>") == 1 and user.count("</source>") == 1

# Test: line numbers are padded so two-digit files stay aligned
def test_number_lines_padding():
    numbered = prompts.number_lines("\n".join(f"line{i}" for i in range(1, 11)))
    assert numbered.splitlines()[0] == " 1 | line1"
    assert numbered.splitlines()[9] == "10 | line10"

# Test: braces in Solidity code don't break the prompt template
def test_braces_in_source():
    user = prompts.build_user_prompt("contract A { function f() public { } }")
    assert "contract A { function f() public { } }" in user
