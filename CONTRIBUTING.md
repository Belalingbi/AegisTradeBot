# Contributing to AegisTradeBot

Thank you for your interest in contributing to **AegisTradeBot**!

## Guidelines

1. **Financial Precision**: Never use `float` for prices, quantities, balances, or PnL. Always use `decimal.Decimal` in Python and decimal strings in TypeScript/JSON.
2. **Security First**:
   - Never log secrets, API keys, or JWT tokens.
   - Never bypass the synchronous `RiskGate` for any order path.
   - Use parameterized SQL queries exclusively.
3. **Testing**:
   - Add unit tests in `backend/tests/` for any new adapter, risk rule, strategy, or security control.
   - Run `pytest` and `npm run build` before submitting a Pull Request.
4. **Pull Requests**:
   - Fork the repository on GitHub (`https://github.com/Belalingbi/`)
   - Create a feature branch (`git checkout -b feat/my-feature`)
   - Commit with clear messages and open a Pull Request.

## Contact

- **Author**: Belalingbi Steve (CyberAnonymat Project)
- **GitHub**: https://github.com/Belalingbi/
- **Email**: `belalingbi@gmail.com` | `belalingbi@europe.com` | `cyberanonymat@gmail.com`
