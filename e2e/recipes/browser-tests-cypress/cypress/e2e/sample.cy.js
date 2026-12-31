it('says hello', () => {
  cy.visit('/')
  cy.contains('h1', 'Hello')
})
