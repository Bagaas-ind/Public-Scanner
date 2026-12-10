import httpx
import pytest

from public_scanner.scanners.email_scan import check_email_breaches, mask_email


def test_mask_email():
    assert mask_email("bagas@example.com") == "b****@example.com"


def test_requires_explicit_external_query_confirmation():
    with pytest.raises(ValueError, match="not confirmed"):
        check_email_breaches("person@example.com", "key")


def test_rejects_invalid_email():
    with pytest.raises(ValueError, match="Invalid email"):
        check_email_breaches("not-an-email", "key", confirm_external_query=True)


def test_returns_no_breach_on_404():
    def handler(request):
        return httpx.Response(404, request=request)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = check_email_breaches(
            "person@example.com", "test-key", confirm_external_query=True, client=client
        )
    assert result["breached"] is False
    assert result["email"] == "p****@example.com"


def test_parses_breach_response():
    def handler(request):
        assert request.headers["hibp-api-key"] == "test-key"
        assert "person%40example.com" in str(request.url)
        return httpx.Response(
            200,
            json=[
                {
                    "Name": "ExampleBreach",
                    "Title": "Example Breach",
                    "Domain": "example.org",
                    "BreachDate": "2024-01-01",
                    "AddedDate": "2024-02-01T00:00:00Z",
                    "DataClasses": ["Email addresses", "Passwords"],
                    "IsVerified": True,
                    "IsSensitive": False,
                }
            ],
            request=request,
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = check_email_breaches(
            "person@example.com", "test-key", confirm_external_query=True, client=client
        )
    assert result["breached"] is True
    assert result["breach_count"] == 1
    assert result["breaches"][0]["data_classes"] == ["Email addresses", "Passwords"]
