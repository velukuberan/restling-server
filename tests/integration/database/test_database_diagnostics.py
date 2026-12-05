"""Verify SQLAlchemy parameter redaction with actual PostgreSQL statements."""

import logging

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DataError

SENSITIVE_VALUE = "synthetic-f14-sensitive-parameter-8472"
HIDDEN_PARAMETERS = "SQL parameters hidden due to hide_parameters=True"


def test_statement_logging_hides_bound_parameters(
    test_engine: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    statement = "SELECT CAST(:value AS text)"
    with caplog.at_level(logging.INFO, logger="sqlalchemy.engine"):
        with test_engine.connect() as connection:
            assert connection.scalar(text(statement), {"value": SENSITIVE_VALUE}) == (
                SENSITIVE_VALUE
            )

    assert "SELECT CAST(" in caplog.text
    assert HIDDEN_PARAMETERS in caplog.text
    assert SENSITIVE_VALUE not in caplog.text


def test_statement_exception_hides_bound_parameters_and_rolls_back(
    test_engine: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    # Division by zero produces a genuine PostgreSQL error without echoing
    # the synthetic text parameter in the native driver diagnostic.
    statement = "SELECT length(CAST(:value AS text)) / CAST(:divisor AS integer)"
    with caplog.at_level(logging.INFO, logger="sqlalchemy.engine"):
        with test_engine.connect() as connection:
            with pytest.raises(DataError) as failure:
                with connection.begin():
                    connection.execute(
                        text(statement), {"value": SENSITIVE_VALUE, "divisor": 0}
                    )

            assert not connection.in_transaction()
            assert connection.scalar(text("SELECT 1")) == 1

    diagnostic = str(failure.value)
    assert "division by zero" in diagnostic.lower()
    assert "SELECT length(" in diagnostic
    assert HIDDEN_PARAMETERS in diagnostic
    assert SENSITIVE_VALUE not in diagnostic
    assert HIDDEN_PARAMETERS in caplog.text
    assert SENSITIVE_VALUE not in caplog.text
