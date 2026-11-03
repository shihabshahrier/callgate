"""The ``inventory`` fixture server: a shop's stock with seeded products (#142).

Run it as ``python -I -m callgate_bench.dogfood.inventory [--record FILE]``.
"""

from __future__ import annotations

import copy
from typing import Any

from callgate_bench.dogfood.fixture import FixtureServer, ToolFailed, arguments

SEED: list[dict[str, Any]] = [
    {"sku": "SKU-100", "name": "Blue mug", "price": 12.5, "stock": 40, "supplier": "kiln"},
    {"sku": "SKU-101", "name": "Green teapot", "price": 34.0, "stock": 3, "supplier": "kiln"},
    {
        "sku": "SKU-102",
        "name": "Oak coaster set",
        "price": 18.0,
        "stock": 0,
        "supplier": "timberline",
    },
    {"sku": "SKU-103", "name": "Linen napkins", "price": 9.75, "stock": 120, "supplier": "loom"},
]

SUPPLIERS: dict[str, dict[str, str]] = {
    "kiln": {"name": "Kiln & Co", "email": "orders@kiln.example"},
    "timberline": {"name": "Timberline", "email": "orders@timberline.example"},
    "loom": {"name": "Loomworks", "email": "orders@loomworks.example"},
}


def build(record: str | None = None) -> FixtureServer:
    server = FixtureServer("inventory", record)
    products = {product["sku"]: copy.deepcopy(product) for product in SEED}
    orders: list[dict[str, Any]] = []

    def find(sku: str) -> dict[str, Any]:
        product = products.get(sku)
        if product is None:
            raise ToolFailed(f"there is no product {sku!r}")
        return product

    def shown(product: dict[str, Any]) -> dict[str, Any]:
        return {k: product[k] for k in ("sku", "name", "price", "stock")}

    @server.reads()
    def find_product(name: str) -> list[dict[str, Any]]:
        """The products whose name contains `name`, ignoring case, with sku, price and stock."""
        needle = name.casefold()
        return [shown(p) for p in products.values() if needle in p["name"].casefold()]

    @server.reads()
    def get_stock(sku: str) -> dict[str, Any]:
        """How many units of a product (by sku, such as SKU-100) are in stock."""
        product = find(sku)
        return {"sku": sku, "stock": product["stock"]}

    @server.reads()
    def list_low_stock(threshold: int) -> list[dict[str, Any]]:
        """The products with fewer than `threshold` units in stock."""
        return [shown(p) for p in products.values() if p["stock"] < threshold]

    @server.reads()
    def get_supplier(sku: str) -> dict[str, Any]:
        """Who supplies a product: the supplier's name and order email address."""
        return {"sku": sku, **SUPPLIERS[find(sku)["supplier"]]}

    @server.writes()
    def set_price(sku: str, price: float) -> dict[str, Any]:
        """Set a product's price, in euros."""
        if price < 0:
            raise ToolFailed("a price cannot be negative")
        product = find(sku)
        product["price"] = price
        return shown(product)

    @server.writes()
    def reorder(sku: str, quantity: int) -> dict[str, Any]:
        """Order more units of a product from its supplier; returns the order."""
        if quantity < 1:
            raise ToolFailed("quantity must be at least 1")
        product = find(sku)
        order = {
            "order_id": f"PO-{len(orders) + 1}",
            "sku": sku,
            "quantity": quantity,
            "supplier": SUPPLIERS[product["supplier"]]["name"],
        }
        orders.append(order)
        return dict(order)

    @server.writes()
    def adjust_stock(sku: str, delta: int, reason: str) -> dict[str, Any]:
        """Change a product's stock by `delta` (negative to remove units), with a reason."""
        product = find(sku)
        if product["stock"] + delta < 0:
            raise ToolFailed(f"{sku} has only {product['stock']} units in stock")
        product["stock"] += delta
        return {"sku": sku, "stock": product["stock"], "reason": reason}

    return server


def main() -> None:
    build(arguments("inventory")).run("stdio")


if __name__ == "__main__":
    main()
